"""M1 contract tests. Only identity setup and simulated expiry touch SQLite."""

from hashlib import sha256
from secrets import token_urlsafe
from time import time

import pytest
from fastapi.testclient import TestClient

from bot_transfer.app import create_app
from bot_transfer.db import transaction

ORIGIN = "https://files.example.com"
INDEX = "/projects/alpha/index.json"
DATA = b"\x00\xff\x80\n\r\n"
PATH = "资料/第二版 #1 100%.bin"


@pytest.fixture
def auth():
    return {
        name: {"Authorization": "Bearer bt_" + token_urlsafe(32)}
        for name in ("gpt", "claude", "claw")
    }


@pytest.fixture
def api(tmp_path, auth):
    app = create_app(root=tmp_path, base_url=ORIGIN)
    now = int(time())
    with transaction(tmp_path, write=True) as db:
        for name, headers in auth.items():
            key = headers["Authorization"].removeprefix("Bearer ")
            db.execute("INSERT INTO clients(id) VALUES (?)", (name,))
            db.execute(
                "INSERT INTO api_keys(id, client_id, key_hash, created_at) VALUES (?,?,?,?)",
                (name + "-key", name, sha256(key.encode()).hexdigest(), now),
            )
        for project in ("alpha", "beta"):
            space_id = f"projects/{project}"
            db.execute(
                "INSERT INTO spaces(id, kind, owner_client_id, head) VALUES (?, 'project', NULL, 0)",
                (space_id,),
            )
            db.execute(
                "INSERT INTO revisions(space_id, revision, created_at) VALUES (?, 0, ?)",
                (space_id, now),
            )
        db.executemany(
            "INSERT INTO grants(client_id, space_id, prefix, can_write, expires_at) VALUES (?, ?, '', ?, NULL)",
            [(name, "projects/alpha", 1) for name in auth]
            + [("gpt", "projects/beta", 1), ("claw", "projects/beta", 0)],
        )
    with TestClient(app, base_url=ORIGIN) as client:
        yield client


def post(api, headers, endpoint, **payload):
    return api.post("/api/" + endpoint, headers=headers, json=payload)


def commit(api, headers, revision, *changes, project="alpha", rid="test"):
    return post(
        api,
        headers,
        "commit",
        project=project,
        base_revision=revision,
        request_id=rid,
        message="交接",
        changes=[{"action": "write", **c} for c in changes],
    )


def upload(api, headers, **fields):
    return api.post(
        "/api/upload",
        headers=headers,
        files={"file": ("input.bin", DATA)},
        data={"project": "alpha", **fields},
    )


def test_three_client_handoff_and_snapshot_links(api, auth):
    gpt, claude, claw = auth["gpt"], auth["claude"], auth["claw"]
    discovery = api.get(
        "/index.json", headers={**claude, "Host": "untrusted.invalid"}
    ).json()
    assert discovery["protocol"] == "4.0"
    assert [p["id"] for p in discovery["projects"]] == ["alpha"]
    project = discovery["projects"][0]
    assert project["url"] == ORIGIN + INDEX
    assert project["can_write"] and project["revision"] == 0

    digest = sha256(DATA).hexdigest()
    staged = upload(api, gpt, size=len(DATA), sha256=digest).json()
    assert staged["sha256"] == digest and staged["size"] == len(DATA)
    assert api.get(INDEX, headers=claude).json()["files"] == []
    result = commit(
        api,
        gpt,
        0,
        {"path": PATH, "upload_id": staged["upload_id"]},
        {"path": "HANDOFF.md", "content": "请检查"},
    ).json()
    assert result["author"] == "gpt" and result["revision"] == 1

    manifest = api.get(
        project["url"], headers=claude, params={"prefix": "资料/"}
    ).json()
    [entry] = manifest["files"]
    assert (entry["path"], entry["size"], entry["sha256"]) == (PATH, len(DATA), digest)
    link = entry["url"]
    assert link.startswith(ORIGIN + "/projects/alpha/revisions/1/files/")
    assert api.get(link).status_code == 401
    downloaded = api.get(link, headers=claude)
    assert downloaded.content == DATA
    assert downloaded.headers["content-type"] == "application/octet-stream"
    assert downloaded.headers["content-disposition"].startswith("attachment")
    assert (
        commit(api, claude, 1, {"path": PATH, "content": "已审查"}).json()["revision"]
        == 2
    )

    old = api.get("/projects/alpha/revisions/1/index.json", headers=claw).json()
    assert old["author"] == "gpt" and old["revision"] == 1
    assert api.get(link, headers=claw).content == DATA
    ticket = post(api, claw, "ticket", project="alpha", revision=2, path=PATH).json()
    assert ticket["url"].startswith(ORIGIN + "/d/")
    assert api.get(ticket["url"]).content == "已审查".encode()
    assert (
        commit(api, claw, 2, {"path": "reports/r2.txt", "content": "OK"}).json()[
            "revision"
        ]
        == 3
    )
    latest = api.get(INDEX, headers=gpt).json()
    assert latest["author"] == "claw"
    files = {f["path"]: f["url"] for f in latest["files"]}
    assert api.get(files["HANDOFF.md"], headers=gpt).content == "请检查".encode()
    assert api.get(files["reports/r2.txt"], headers=gpt).content == b"OK"


def test_authentication_and_project_boundaries(api, auth):
    for headers in ({}, {"Authorization": "Bearer unknown"}):
        assert api.get("/index.json", headers=headers).status_code == 401
    beta = {"path": "test", "content": "limited"}
    assert commit(api, auth["gpt"], 0, beta, project="beta").status_code == 200
    index = "/projects/beta/index.json"
    link = api.get(index, headers=auth["claw"]).json()["files"][0]["url"]
    assert api.get(index, headers=auth["claude"]).status_code == 404
    assert api.get(link, headers=auth["claude"]).status_code == 404
    assert (
        post(
            api, auth["claude"], "ticket", project="beta", revision=1, path="test"
        ).status_code
        == 404
    )
    assert commit(api, auth["claw"], 1, beta, project="beta").status_code == 403
    assert upload(api, auth["claw"], project="beta").status_code == 403


def test_upload_checks_isolation_and_expiry(api, auth, tmp_path):
    gpt = auth["gpt"]
    assert upload(api, gpt, size=len(DATA) + 1).status_code == 422
    assert upload(api, gpt, sha256="0" * 64).status_code == 422
    item = {"path": PATH, "upload_id": upload(api, gpt).json()["upload_id"]}
    assert commit(api, auth["claude"], 0, item).status_code == 404
    assert commit(api, gpt, 0, item, project="beta").status_code == 404
    with transaction(tmp_path, write=True) as db:
        db.execute("UPDATE uploads SET expires_at=0")
    assert commit(api, gpt, 0, item).status_code == 404
    assert api.get(INDEX, headers=gpt).json()["revision"] == 0


def test_atomicity_idempotency_and_conflicts(api, auth):
    gpt = auth["gpt"]
    item = {"path": PATH, "upload_id": upload(api, gpt).json()["upload_id"]}
    missing = {"path": "no.bin", "upload_id": "up_missing"}
    assert commit(api, gpt, 0, item, missing).status_code == 404
    assert api.get(INDEX, headers=gpt).json()["files"] == []
    saved = commit(api, gpt, 0, item)
    assert saved.status_code == 200
    # In M2, stale base_revision touching the SAME file conflicts (409),
    # while touching a DIFFERENT file auto-merges cleanly (200).
    same_path = {"path": PATH, "content": "conflicting"}
    assert commit(api, gpt, 0, same_path, rid="stale-same").status_code == 409
    empty = {"path": "empty.txt", "content": ""}
    assert commit(api, gpt, 1, empty).status_code == 409
    assert commit(api, gpt, 1, item, rid="consumed").status_code == 404
    merged = commit(api, gpt, 0, empty, rid="stale-diff")
    assert merged.status_code == 200
    assert merged.json()["revision"] == 2 and merged.json()["merged"] is True
    assert commit(api, gpt, 0, item).json() == saved.json()
    conflict = {"path": "资料", "content": "parent"}
    assert commit(api, gpt, 2, conflict, rid="parent").status_code == 409
    assert api.get(INDEX, headers=gpt).json()["revision"] == 2


@pytest.mark.parametrize(
    "path", ["../a", "/a", "a//b", "a\\b", "a:b", "a\n", "长" * 86]
)
def test_invalid_logical_path(api, auth, path):
    assert commit(api, auth["gpt"], 0, {"path": path, "content": ""}).status_code == 422


def test_json_limits_and_invalid_batch(api, auth):
    empty = {"path": "index.json", "content": ""}
    gpt = auth["gpt"]
    for changes in [
        [empty, empty],
        [dict(empty, upload_id="up_example")],
        [dict(empty, author="claude")],
        [{"path": "missing-source"}],
    ]:
        assert commit(api, gpt, 0, *changes).status_code == 422
    large = dict(empty, content="x" * (1024 * 1024))
    assert commit(api, gpt, 0, large).status_code == 413
    assert commit(api, gpt, 0, empty).status_code == 200
    [file] = api.get(INDEX, headers=gpt).json()["files"]
    assert file["size"] == 0
    assert api.get(file["url"], headers=gpt).content == b""


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("UPDATE tickets SET expires_at=0", 200),
        ("UPDATE api_keys SET revoked_at=1 WHERE client_id='gpt'", 401),
        ("UPDATE clients SET enabled=0 WHERE id='gpt'", 401),
        ("DELETE FROM grants WHERE client_id='gpt' AND space_id='projects/alpha'", 404),
    ],
)
def test_ticket_invalidation(api, auth, tmp_path, sql, expected):
    gpt = auth["gpt"]
    assert commit(api, gpt, 0, {"path": PATH, "content": "data"}).status_code == 200
    url = post(api, gpt, "ticket", project="alpha", revision=1, path=PATH).json()["url"]
    assert api.get(url).content == api.get(url).content == b"data"
    with transaction(tmp_path, write=True) as db:
        db.execute(sql)
    assert api.get(url).status_code == 404
    assert api.get(INDEX, headers=gpt).status_code == expected
    assert api.get(INDEX, headers=auth["claude"]).status_code == 200


def test_openapi_and_ticket_range(api, auth):
    paths = api.get("/openapi.json").json()["paths"]
    for path, operations in paths.items():
        operation = next(iter(operations.values()))
        assert bool(operation.get("security")) == (path not in {"/d/{token}", "/skill.md"})
        if "/files/" in path or path.startswith("/d/"):
            assert (
                "application/octet-stream" in operation["responses"]["200"]["content"]
            )

    item = {"path": PATH, "upload_id": upload(api, auth["gpt"]).json()["upload_id"]}
    assert commit(api, auth["gpt"], 0, item).status_code == 200
    url = post(
        api, auth["claw"], "ticket", project="alpha", revision=1, path=PATH
    ).json()["url"]
    part = api.get(url, headers={"Range": "bytes=1-3"})
    assert part.status_code == 206 and part.content == DATA[1:4]
    assert "no-store" in part.headers["cache-control"]
    assert part.headers["x-content-type-options"] == "nosniff"


def test_limit_streamed_json_and_validate_before_parsing(api, auth):
    assert api.post("/api/upload", content=b"not multipart").status_code == 401
    response = api.post(
        "/api/commit",
        headers={**auth["gpt"], "Content-Type": "application/json"},
        content=iter([b"x" * (1024 * 1024), b"x"]),
    )
    assert response.status_code == 413


def test_rolled_back_upload_after_storage_failure(api, auth, monkeypatch):
    gpt = auth["gpt"]
    staged = {"path": PATH, "upload_id": upload(api, gpt).json()["upload_id"]}

    def fail(*args):
        raise OSError("simulated storage error")

    with monkeypatch.context() as patch:
        patch.setattr("bot_transfer.commits.persist", fail)
        with pytest.raises(OSError, match="simulated storage"):
            commit(api, gpt, 0, staged, {"path": "second", "content": "data"})
    assert api.get(INDEX, headers=gpt).json()["revision"] == 0
    assert commit(api, gpt, 0, staged).json()["revision"] == 1


def test_origin_and_schema_validation(tmp_path):
    with pytest.raises(ValueError):
        create_app(root=tmp_path, base_url="http://files.example.com")
    create_app(root=tmp_path, base_url=ORIGIN)
    with transaction(tmp_path, write=True) as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        db.execute("PRAGMA user_version=999")
    with pytest.raises(RuntimeError, match="version"):
        create_app(root=tmp_path, base_url=ORIGIN)
