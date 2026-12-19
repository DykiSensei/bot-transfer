"""Run CLI-provisioned identities through a real, isolated HTTP server."""

import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256

import httpx2
import uvicorn

from bot_transfer.app import create_app
from bot_transfer.cli import main
from bot_transfer.db import transaction


@contextmanager
def serve(root):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        config = uvicorn.Config(
            create_app(root=root, base_url=origin),
            access_log=False,
            log_config=None,
            ws="none",
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [sock]}, daemon=True
        )
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() >= deadline:
                    raise RuntimeError("Uvicorn did not start")
                time.sleep(0.01)
            with httpx2.Client(base_url=origin, trust_env=False, timeout=10) as client:
                yield client
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


def test_cli_http_concurrency_and_restart(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))
    headers = {}
    main(["project-add", "test"])
    for name in ("gpt", "claude", "claw"):
        main(["client-add", name])
        headers[name] = {"Authorization": "Bearer " + capsys.readouterr().out.strip()}
        main(["grant", name, "test", "write"])

    with serve(tmp_path) as client:
        assert client.get("/index.json").status_code == 401
        project = client.get("/index.json", headers=headers["gpt"]).json()["projects"][
            0
        ]
        binary = bytes(range(256)) * 5000
        digest = sha256(binary).hexdigest()
        response = client.post(
            "/api/upload",
            headers=headers["gpt"],
            data={"project": "test", "sha256": digest, "size": str(len(binary))},
            files={"file": ("input.bin", binary)},
        )
        assert response.status_code == 200
        path = "assets/测试 #1%.bin"
        first = {
            "project": "test",
            "base_revision": 0,
            "message": "input",
            "request_id": "r1",
            "changes": [
                {
                    "action": "write",
                    "path": path,
                    "upload_id": response.json()["upload_id"],
                }
            ],
        }
        assert (
            client.post("/api/commit", headers=headers["gpt"], json=first).json()[
                "revision"
            ]
            == 1
        )
        manifest = client.get(project["url"], headers=headers["claude"]).json()
        assert (
            client.get(manifest["files"][0]["url"], headers=headers["claude"]).content
            == binary
        )
        body = {"project": "test", "revision": 1, "path": path}
        link = client.post("/api/ticket", headers=headers["claw"], json=body).json()[
            "url"
        ]
        assert client.get(link).content == binary
        main(["revoke", "claw", "test"])
        main(["grant", "claw", "test", "write"])
        assert client.get(link).status_code == 404

        barrier = threading.Barrier(2)

        def submit(name):
            batch = {
                **first,
                "base_revision": 1,
                "request_id": name,
                "changes": [{"action": "write", "path": "report.txt", "content": name}],
            }
            barrier.wait(timeout=5)
            return client.post(
                "/api/commit", headers=headers[name], json=batch
            ).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = dict(
                zip(("claude", "claw"), pool.map(submit, ("claude", "claw")))
            )
        assert sorted(results.values()) == [200, 409]

        # M2 concurrent auto-merge over live HTTP: different files from the same base BOTH succeed!
        merge_barrier = threading.Barrier(2)

        def submit_disjoint(name):
            batch = {
                "project": "test",
                "base_revision": 2,
                "message": f"disjoint-{name}",
                "request_id": f"disjoint-{name}",
                "changes": [
                    {"action": "write", "path": f"notes/{name}.txt", "content": name}
                ],
            }
            merge_barrier.wait(timeout=5)
            return client.post(
                "/api/commit", headers=headers[name], json=batch
            ).json()

        with ThreadPoolExecutor(max_workers=2) as pool:
            disjoint_results = dict(
                zip(("claude", "claw"), pool.map(submit_disjoint, ("claude", "claw")))
            )
        assert sorted(r["revision"] for r in disjoint_results.values()) == [3, 4]
        assert sorted(r["merged"] for r in disjoint_results.values()) == [False, True]

        # M3 live HTTP resumable chunked upload + interruption/resume + archive/diff check
        big = bytes(range(256)) * 40
        big_sha = sha256(big).hexdigest()
        sess = client.post(
            "/api/uploads/init",
            headers=headers["gpt"],
            json={"project": "test", "total_size": len(big), "sha256": big_sha, "chunk_size": 4096},
        ).json()
        sid = sess["session_id"]
        assert client.post(f"/api/uploads/{sid}/parts/1", headers=headers["gpt"], content=big[:4096]).status_code == 200
        assert client.get(f"/api/uploads/{sid}", headers=headers["gpt"]).json()["received_parts"] == [1]
        assert client.post(f"/api/uploads/{sid}/parts/2", headers=headers["gpt"], content=big[4096:8192]).status_code == 200
        assert client.post(f"/api/uploads/{sid}/parts/3", headers=headers["gpt"], content=big[8192:]).status_code == 200
        up_id = client.post(f"/api/uploads/{sid}/complete", headers=headers["gpt"]).json()["upload_id"]
        r5 = client.post(
            "/api/commit",
            headers=headers["gpt"],
            json={
                "project": "test",
                "base_revision": 4,
                "request_id": "chunked-loopback",
                "message": "chunked",
                "changes": [{"action": "write", "path": "big.bin", "upload_id": up_id}],
            },
        )
        assert r5.status_code == 200 and r5.json()["revision"] == 5
        diff_res = client.get(
            "/projects/test/diff.json", headers=headers["claude"], params={"from": 4, "to": 5}
        ).json()
        assert [f["path"] for f in diff_res["added"]] == ["big.bin"]
        assert client.get(diff_res["added"][0]["url"], headers=headers["claude"]).content == big

    with serve(tmp_path) as client:
        restored = client.get(
            "/projects/test/index.json", headers=headers["gpt"]
        ).json()
        assert restored["revision"] == 5
        assert (
            client.post("/api/commit", headers=headers["gpt"], json=first).json()[
                "revision"
            ]
            == 1
        )
        files = {f["path"]: f["url"] for f in restored["files"]}
        assert client.get(files[path], headers=headers["gpt"]).content == binary
        assert client.get(files["notes/claude.txt"], headers=headers["gpt"]).text == "claude"
        assert client.get(files["notes/claw.txt"], headers=headers["gpt"]).text == "claw"
        r2_manifest = client.get(
            "/projects/test/revisions/2/index.json", headers=headers["gpt"]
        ).json()
        assert results[r2_manifest["author"]] == 200
        assert (
            client.get(files["report.txt"], headers=headers["gpt"]).text
            == r2_manifest["author"]
        )

    with transaction(tmp_path) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
