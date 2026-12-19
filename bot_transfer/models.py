"""Request and response contracts shared with the OpenAPI schema."""

import unicodedata
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from .storage import (
    DEFAULT_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    MAX_CHUNKED_FILE,
    MIN_CHUNK_SIZE,
)

ID_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,63}$"
SPACE_PATTERN = r"^(shared|(?:projects|private)/[a-z0-9][a-z0-9_-]{0,63})$"
Identifier = Annotated[str, Field(pattern=ID_PATTERN)]
SpaceId = Annotated[str, Field(pattern=SPACE_PATTERN)]
Revision = Annotated[int, Field(ge=0, le=2**63 - 1)]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
RequestId = Annotated[str, Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")]
SessionId = Annotated[str, Field(pattern=r"^us_[A-Za-z0-9_-]{16,64}$")]


def check_path(value: str) -> str:
    if (
        len(value.encode()) > 1024
        or any(c in "\\:" or unicodedata.category(c) == "Cc" for c in value)
        or any(p in ("", ".", "..") or len(p.encode()) > 255 for p in value.split("/"))
    ):
        raise ValueError("invalid relative path")
    return value


def check_prefix(value: str) -> str:
    if value:
        if not value.endswith("/"):
            raise ValueError("directory prefix must end with '/'")
        check_path(value[:-1])
    return value


def resolve_space(project: str | None, space: str | None) -> str:
    if (project is None) == (space is None):
        raise ValueError("specify either project or space")
    return f"projects/{project}" if project is not None else space


def project_name(space_id: str) -> str | None:
    return space_id.removeprefix("projects/") if space_id.startswith("projects/") else None


FilePath = Annotated[str, AfterValidator(check_path)]
Prefix = Annotated[str, AfterValidator(check_prefix)]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Write(Input):
    action: Literal["write"]
    path: FilePath
    content: str | None = None
    upload_id: str | None = Field(None, min_length=1, max_length=128)

    @model_validator(mode="after")
    def one_source(self):
        if (self.content is None) == (self.upload_id is None):
            raise ValueError("choose either content or upload_id")
        return self


class Mkdir(Input):
    action: Literal["mkdir"]
    path: FilePath


class Delete(Input):
    action: Literal["delete"]
    path: FilePath


class Move(Input):
    action: Literal["move"]
    from_path: FilePath
    path: FilePath

    @model_validator(mode="after")
    def valid_move(self):
        if (
            self.from_path == self.path
            or self.path.startswith(self.from_path + "/")
            or self.from_path.startswith(self.path + "/")
        ):
            raise ValueError("move source and destination cannot overlap")
        return self


Change = Annotated[Write | Mkdir | Delete | Move, Field(discriminator="action")]


class Commit(Input):
    project: Identifier | None = None
    space: SpaceId | None = None
    base_revision: Revision
    request_id: RequestId
    message: str = Field(min_length=1, max_length=500)
    changes: list[Change] = Field(min_length=1, max_length=100)

    @property
    def space_id(self) -> str:
        return resolve_space(self.project, self.space)

    @model_validator(mode="after")
    def validate_commit(self):
        resolve_space(self.project, self.space)
        seen_paths: set[str] = set()
        move_roots: list[str] = []
        upload_ids: list[str] = []
        all_paths: list[str] = []
        for change in self.changes:
            paths = (
                [change.from_path, change.path]
                if isinstance(change, Move)
                else [change.path]
            )
            for p in paths:
                if p in seen_paths:
                    raise ValueError("duplicate path in commit")
                seen_paths.add(p)
                all_paths.append(p)
            if isinstance(change, Move):
                move_roots.extend((change.from_path, change.path))
            elif isinstance(change, Write) and change.upload_id is not None:
                upload_ids.append(change.upload_id)
        if len(set(upload_ids)) != len(upload_ids):
            raise ValueError("duplicate upload_id in commit")
        for root in move_roots:
            prefix = root + "/"
            for p in all_paths:
                if p.startswith(prefix):
                    raise ValueError("cannot combine move with nested path changes")
        return self


class TicketRequest(Input):
    project: Identifier | None = None
    space: SpaceId | None = None
    revision: Revision
    path: FilePath

    @property
    def space_id(self) -> str:
        return resolve_space(self.project, self.space)

    @model_validator(mode="after")
    def validate_space(self):
        resolve_space(self.project, self.space)
        return self


class TrashRestoreRequest(Input):
    project: Identifier | None = None
    space: SpaceId | None = None
    trash_id: str = Field(min_length=1, max_length=128)
    request_id: RequestId
    message: str | None = Field(None, min_length=1, max_length=500)
    target_path: FilePath | None = None
    overwrite: bool = False

    @property
    def space_id(self) -> str:
        return resolve_space(self.project, self.space)

    @model_validator(mode="after")
    def validate_space(self):
        resolve_space(self.project, self.space)
        return self


class UploadInitRequest(Input):
    project: Identifier | None = None
    space: SpaceId | None = None
    total_size: int = Field(ge=0, le=MAX_CHUNKED_FILE)
    sha256: Digest
    chunk_size: int = Field(
        default=DEFAULT_CHUNK_SIZE, ge=MIN_CHUNK_SIZE, le=MAX_CHUNK_SIZE
    )

    @property
    def space_id(self) -> str:
        return resolve_space(self.project, self.space)

    @model_validator(mode="after")
    def validate_init(self):
        resolve_space(self.project, self.space)
        part_count = 1 if self.total_size == 0 else (self.total_size + self.chunk_size - 1) // self.chunk_size
        if part_count > 10000:
            raise ValueError("too many parts; increase chunk_size")
        return self


class UploadSession(BaseModel):
    session_id: str
    space: str
    total_size: int
    chunk_size: int
    part_count: int
    sha256: Digest
    received_parts: list[int]
    expires_at: int
    completed_upload_id: str | None = None


class UploadPartResult(BaseModel):
    session_id: str
    part_number: int
    size: int
    sha256: Digest


class UploadAborted(BaseModel):
    session_id: str
    aborted: Literal[True] = True


class GrantScope(BaseModel):
    prefix: str
    can_write: bool
    expires_at: int | None


class SpaceSummary(BaseModel):
    id: str
    kind: Literal["project", "shared", "private"]
    revision: int
    can_write: bool
    scopes: list[GrantScope]
    url: str


class Project(BaseModel):
    id: str
    revision: int
    can_write: bool
    url: str


class Index(BaseModel):
    protocol: Literal["4.0"] = "4.0"
    projects: list[Project]
    spaces: list[SpaceSummary]


class FileEntry(BaseModel):
    path: str
    available: bool = True
    size: int
    sha256: Digest
    url: str


class Manifest(BaseModel):
    project: str | None
    space: str
    revision: int
    author: str | None
    message: str
    created_at: int
    pinned: bool
    files: list[FileEntry]
    directories: list[str]


class RevisionSummary(BaseModel):
    revision: int
    author: str | None
    message: str
    created_at: int
    pinned: bool
    base_revision: int | None


class History(BaseModel):
    project: str | None
    space: str
    head: int
    revisions: list[RevisionSummary]


class DiffAdded(BaseModel):
    path: str
    size: int
    sha256: Digest
    url: str


class DiffModified(BaseModel):
    path: str
    size: int
    sha256: Digest
    old_size: int
    old_sha256: Digest
    url: str


class DiffDeleted(BaseModel):
    path: str
    old_size: int
    old_sha256: Digest


class Diff(BaseModel):
    project: str | None
    space: str
    from_revision: int
    to_revision: int
    added: list[DiffAdded]
    modified: list[DiffModified]
    deleted: list[DiffDeleted]
    directories_added: list[str]
    directories_deleted: list[str]


class Usage(BaseModel):
    project: str | None
    space: str
    unique_bytes: int
    snapshot_bytes: int
    trash_bytes: int
    staged_bytes: int
    quota_bytes: int | None
    remaining_bytes: int | None


class TrashItem(BaseModel):
    id: str
    path: str
    size: int
    sha256: Digest
    deleted_by: str
    source_revision: int
    deleted_in_revision: int
    deleted_at: int
    expires_at: int


class TrashList(BaseModel):
    project: str | None
    space: str
    items: list[TrashItem]


class Uploaded(BaseModel):
    upload_id: str
    size: int
    sha256: Digest
    expires_at: int


class Committed(BaseModel):
    project: str | None
    space: str
    revision: int
    author: str
    request_id: str
    merged: bool = False


class Ticket(BaseModel):
    url: str
    expires_at: int
