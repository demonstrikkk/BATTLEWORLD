"""Secure uploaded-project intake and isolated git workspace management.

Uploaded ZIP archives are validated entry-by-entry and extracted manually into
a dedicated directory. Nothing from the archive is executed, no entry may
escape the workspace, symlinks/encrypted/special entries are rejected, and a
fresh local git baseline is created so the Blue agent can patch tracked files
and produce reviewable diffs.
"""

from __future__ import annotations

import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROJECTS_DIR = REPO_ROOT / "state" / "projects"
DEFAULT_MAX_ARCHIVE_BYTES = 0
DEFAULT_MAX_UNCOMPRESSED_BYTES = 0
DEFAULT_MAX_FILES = 0
MAX_ARCHIVE_BYTES_ENV = "BATTLEWORLD_MAX_UPLOAD_BYTES"
MAX_UNCOMPRESSED_ENV = "BATTLEWORLD_MAX_UNCOMPRESSED_BYTES"
MAX_FILES_ENV = "BATTLEWORLD_MAX_UPLOAD_FILES"
DEFAULT_PROJECT_NAME = "Uploaded project"
_MAX_PATH_DEPTH = 0
_MAX_FILENAME_CHARS = 255
_EXTRACT_CHUNK = 64 * 1024
_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")
_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}


class ProjectIntakeError(ValueError):
    """Raised when an uploaded archive is rejected by the safe intake rules."""


class ProjectNotFoundError(LookupError):
    """Raised when a requested project id does not exist."""


class ProjectWorkspaceError(RuntimeError):
    """Raised when no safe git workspace can be prepared for a project."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < 0:
        raise ValueError(f"{name} must be non-negative (0 for unlimited)")
    return value


@dataclass(frozen=True, slots=True)
class ProjectIntakeConfig:
    """Limits and storage root for uploaded projects."""

    projects_dir: Path = DEFAULT_PROJECTS_DIR
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES
    max_files: int = DEFAULT_MAX_FILES

    @classmethod
    def from_env(cls, *, projects_dir: str | Path | None = None) -> "ProjectIntakeConfig":
        root = (
            Path(projects_dir).expanduser()
            if projects_dir is not None
            else Path(
                (os.getenv("BATTLEWORLD_ARENA_PROJECTS_DIR") or "").strip()
                or str(DEFAULT_PROJECTS_DIR)
            ).expanduser()
        )
        return cls(
            projects_dir=root,
            max_archive_bytes=_env_int(MAX_ARCHIVE_BYTES_ENV, DEFAULT_MAX_ARCHIVE_BYTES),
            max_uncompressed_bytes=_env_int(MAX_UNCOMPRESSED_ENV, DEFAULT_MAX_UNCOMPRESSED_BYTES),
            max_files=_env_int(MAX_FILES_ENV, DEFAULT_MAX_FILES),
        )


def validate_archive_filename(filename: str | None) -> str:
    """Validate the client-supplied upload filename and return its clean name."""
    if not isinstance(filename, str) or not filename.strip():
        raise ProjectIntakeError("A ZIP project archive filename is required")
    name = Path(filename.replace("\\", "/")).name.strip()
    if not name or name in {".", ".."}:
        raise ProjectIntakeError("Invalid project archive filename")
    if len(name) > _MAX_FILENAME_CHARS or any(ord(ch) < 32 for ch in name):
        raise ProjectIntakeError("Project archive filename is invalid or too long")
    if not name.lower().endswith(".zip"):
        raise ProjectIntakeError("Only ZIP project archives are accepted")
    return name


def _clean_project_name(filename: str) -> str:
    stem = Path(filename).stem.strip() or DEFAULT_PROJECT_NAME
    cleaned = _SAFE_NAME_RE.sub("_", stem).strip(" ._-")
    return (cleaned or DEFAULT_PROJECT_NAME)[:80]


def _validate_member(info: zipfile.ZipInfo, seen: set[str]) -> tuple[str, ...]:
    """Validate one archive entry and return normalized path parts."""
    raw_name = info.filename
    if not isinstance(raw_name, str) or not raw_name or "\x00" in raw_name:
        raise ProjectIntakeError("Archive contains an invalid entry name")
    if "\\" in raw_name:
        raise ProjectIntakeError(f"Archive entry uses a disallowed backslash path: {raw_name!r}")
    if raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
        raise ProjectIntakeError(f"Archive entry uses an absolute path: {raw_name!r}")
    if info.flag_bits & 0x1:
        raise ProjectIntakeError("Encrypted ZIP entries are not supported")

    parts = tuple(part for part in raw_name.rstrip("/").split("/") if part not in {"", "."})
    if not parts:
        if info.is_dir():
            return ()
        raise ProjectIntakeError("Archive contains an empty entry path")
    if any(part == ".." for part in parts):
        raise ProjectIntakeError(f"Archive entry contains path traversal: {raw_name!r}")
    if _MAX_PATH_DEPTH > 0 and len(parts) > _MAX_PATH_DEPTH:
        raise ProjectIntakeError(f"Archive entry path is too deep: {raw_name!r}")
    if any(part.lower() == ".git" for part in parts):
        raise ProjectIntakeError("Uploaded archives must not contain .git metadata")
    if any(
        len(part) > _MAX_FILENAME_CHARS
        or any(ord(ch) < 32 for ch in part)
        or ":" in part
        or part.endswith((".", " "))
        for part in parts
    ):
        raise ProjectIntakeError(f"Archive entry has an invalid path component: {raw_name!r}")
    for part in parts:
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise ProjectIntakeError(f"Archive entry uses a reserved filename: {raw_name!r}")

    mode = info.external_attr >> 16
    file_type = stat.S_IFMT(mode)
    if stat.S_ISLNK(mode):
        raise ProjectIntakeError(f"Archive entry is a symlink, which is not allowed: {raw_name!r}")
    if file_type and file_type not in {stat.S_IFREG, stat.S_IFDIR}:
        raise ProjectIntakeError(f"Archive entry is a special file: {raw_name!r}")

    key = "/".join(parts).casefold()
    if key in seen:
        raise ProjectIntakeError(f"Archive contains duplicate path (case-insensitive): {raw_name!r}")
    seen.add(key)
    return parts


def _read_archive(source: bytes | BinaryIO | Path) -> bytes:
    if isinstance(source, bytes):
        return source
    if isinstance(source, Path):
        return source.read_bytes()
    if hasattr(source, "read"):
        return source.read()
    raise TypeError("archive source must be bytes, a binary stream, or a Path")


def _detect_single_root(repo_dir: Path, files: list[Path]) -> Path | None:
    """Return a redundant single top-level directory when every file lives inside it."""
    if not files:
        return None
    top_levels = {path.relative_to(repo_dir).parts[0] for path in files}
    if len(top_levels) != 1:
        return None
    candidate = repo_dir / next(iter(top_levels))
    if not candidate.is_dir():
        return None
    # Only strip the wrapper when it is a directory and no other top-level entries exist.
    entries = [entry for entry in repo_dir.iterdir() if entry.name != ".git"]
    if len(entries) == 1 and entries[0] == candidate:
        return candidate
    return None


class ProjectStore:
    """Manages validated project archives and their isolated workspaces."""

    def __init__(self, config: ProjectIntakeConfig | None = None) -> None:
        self.config = config or ProjectIntakeConfig.from_env()
        self.root = self.config.projects_dir.expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self._workspace_ready: set[str] = set()

    def _new_project_id(self) -> str:
        return f"prj-{secrets.token_hex(6)}"

    def _project_dir(self, project_id: str) -> Path:
        if not isinstance(project_id, str) or not _PROJECT_ID_RE.match(project_id):
            raise ProjectNotFoundError(f"Invalid project id: {project_id!r}")
        return self.root / project_id

    def _metadata_path(self, project_id: str) -> Path:
        return self._project_dir(project_id) / "project.json"

    def _write_metadata(self, project_id: str, metadata: dict[str, Any]) -> None:
        directory = self._project_dir(project_id)
        directory.mkdir(parents=True, exist_ok=True)
        target = self._metadata_path(project_id)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        temporary.replace(target)

    def _read_metadata(self, project_id: str) -> dict[str, Any]:
        path = self._metadata_path(project_id)
        if not path.is_file():
            raise ProjectNotFoundError(f"Unknown project id: {project_id}")
        try:
            metadata = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ProjectWorkspaceError(f"Project metadata is unreadable for {project_id}") from exc
        if not isinstance(metadata, dict):
            raise ProjectWorkspaceError(f"Project metadata is invalid for {project_id}")
        return metadata

    def _prepare_git_baseline(self, repo_dir: Path) -> None:
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.upper().startswith("GIT_")
        }
        env.update(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_AUTHOR_NAME": "BATTLEWORLD Arena",
                "GIT_AUTHOR_EMAIL": "arena@battleworld.invalid",
                "GIT_COMMITTER_NAME": "BATTLEWORLD Arena",
                "GIT_COMMITTER_EMAIL": "arena@battleworld.invalid",
                "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
                "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
            }
        )
        base = [
            "git",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=BATTLEWORLD Arena",
            "-c",
            "user.email=arena@battleworld.invalid",
        ]

        def run_git(arguments: list[str]) -> None:
            completed = subprocess.run(
                [*base, *arguments],
                cwd=str(repo_dir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                shell=False,
            )
            if completed.returncode != 0:
                detail = (completed.stderr or completed.stdout or "").strip()[:500]
                raise ProjectWorkspaceError(
                    f"Could not initialize project git baseline: {detail or 'git failed'}"
                )

        try:
            run_git(["init", "--quiet"])
            empty_hooks = repo_dir / ".git" / "arena-no-hooks"
            empty_hooks.mkdir(parents=True, exist_ok=True)
            base.extend(["-c", "core.hooksPath=" + str(empty_hooks)])
            run_git(["add", "--all", "--force", "--", "."])
            run_git(["commit", "--quiet", "--no-verify", "-m", "Initial project baseline"])
        except (OSError, subprocess.SubprocessError) as exc:
            raise ProjectWorkspaceError(f"Could not run git for the project workspace: {exc}") from exc

    def submit_zip(self, filename: str | None, source: bytes | BinaryIO | Path) -> dict[str, Any]:
        """Validate, extract, git-baseline, and record one uploaded ZIP project."""
        clean_filename = validate_archive_filename(filename)
        data = _read_archive(source)
        if not data:
            raise ProjectIntakeError("The uploaded archive is empty")
        if self.config.max_archive_bytes > 0 and len(data) > self.config.max_archive_bytes:
            raise ProjectIntakeError(
                f"Uploaded archive exceeds the {self.config.max_archive_bytes}-byte limit"
            )
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, OSError) as exc:
            raise ProjectIntakeError("Uploaded file is not a valid ZIP archive") from exc

        project_id = self._new_project_id()
        project_dir = self._project_dir(project_id)
        repo_dir = project_dir / "repo"
        extraction_root = project_dir / "extracted"
        try:
            project_dir.mkdir(parents=True, exist_ok=False)
            extraction_root.mkdir()
            extracted_files: list[Path] = []
            seen_names: set[str] = set()
            declared_uncompressed = 0
            written_uncompressed = 0
            with archive:
                infos = archive.infolist()
                if not infos:
                    raise ProjectIntakeError("The uploaded archive contains no files")
                if self.config.max_files > 0 and len(infos) > self.config.max_files:
                    raise ProjectIntakeError(
                        f"Archive contains more than {self.config.max_files} entries"
                    )
                for info in infos:
                    parts = _validate_member(info, seen_names)
                    declared_uncompressed += max(0, int(info.file_size))
                    if (
                        self.config.max_uncompressed_bytes > 0
                        and declared_uncompressed > self.config.max_uncompressed_bytes
                    ):
                        raise ProjectIntakeError(
                            "Archive uncompressed size exceeds the configured limit"
                        )
                    if not parts:
                        continue
                    destination = extraction_root.joinpath(*parts)
                    if info.is_dir():
                        destination.mkdir(parents=True, exist_ok=True)
                        continue
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        with archive.open(info, "r") as member, destination.open("xb") as output:
                            while True:
                                chunk = member.read(_EXTRACT_CHUNK)
                                if not chunk:
                                    break
                                written_uncompressed += len(chunk)
                                if (
                                    self.config.max_uncompressed_bytes > 0
                                    and written_uncompressed > self.config.max_uncompressed_bytes
                                ):
                                    raise ProjectIntakeError(
                                        "Archive extracted size exceeds the configured limit"
                                    )
                                output.write(chunk)
                    except FileExistsError as exc:
                        raise ProjectIntakeError(
                            f"Archive contains a conflicting path: {info.filename!r}"
                        ) from exc
                    except ProjectIntakeError:
                        raise
                    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
                        raise ProjectIntakeError(
                            f"Archive entry could not be extracted safely: {info.filename!r}"
                        ) from exc
                    extracted_files.append(destination)

            if not extracted_files:
                raise ProjectIntakeError("The uploaded archive contains no files")

            single_root = _detect_single_root(extraction_root, extracted_files)
            if single_root is not None:
                single_root.replace(repo_dir)
                extraction_root.rmdir()
            else:
                extraction_root.replace(repo_dir)

            if not any(path.is_file() for path in repo_dir.rglob("*")):
                raise ProjectIntakeError("The uploaded archive contains no files")

            files = [
                path.relative_to(repo_dir).as_posix()
                for path in sorted(repo_dir.rglob("*"))
                if path.is_file()
            ]
            self._prepare_git_baseline(repo_dir)
            self._workspace_ready.add(project_id)

            metadata: dict[str, Any] = {
                "project_id": project_id,
                "name": _clean_project_name(clean_filename),
                "original_filename": clean_filename,
                "repo_path": str(repo_dir),
                "file_count": len(files),
                "files": files[:500],
                "files_truncated": len(files) > 500,
                "created_at": _utc_now(),
                "status": "ANALYSIS_PENDING",
                "tier": None,
                "analysis_error": None,
            }
            self._write_metadata(project_id, metadata)
            return metadata
        except Exception:
            shutil.rmtree(project_dir, ignore_errors=True)
            self._workspace_ready.discard(project_id)
            raise

    def get_project(self, project_id: str) -> dict[str, Any]:
        metadata = self._read_metadata(project_id)
        repo_dir = self._project_dir(project_id) / "repo"
        if not repo_dir.is_dir():
            raise ProjectWorkspaceError(f"Project workspace is missing for {project_id}")
        metadata["repo_path"] = str(repo_dir)
        return metadata

    def repo_path(self, project_id: str) -> Path:
        project_dir = self._project_dir(project_id)
        repo_dir = project_dir / "repo"
        if not repo_dir.is_dir():
            raise ProjectNotFoundError(f"Unknown project id: {project_id}")
        return repo_dir

    def update_analysis(
        self,
        project_id: str,
        *,
        tier: str | None = None,
        error: str | None = None,
        status: str,
    ) -> dict[str, Any]:
        metadata = self.get_project(project_id)
        metadata["status"] = status
        metadata["tier"] = tier
        metadata["analysis_error"] = error
        metadata["analyzed_at"] = _utc_now() if status == "ANALYZED" else None
        self._write_metadata(project_id, metadata)
        return metadata

    def delete_project(self, project_id: str) -> None:
        directory = self._project_dir(project_id)
        if not directory.is_dir():
            raise ProjectNotFoundError(f"Unknown project id: {project_id}")
        shutil.rmtree(directory)
        self._workspace_ready.discard(project_id)


__all__ = [
    "DEFAULT_MAX_ARCHIVE_BYTES",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_UNCOMPRESSED_BYTES",
    "DEFAULT_PROJECTS_DIR",
    "DEFAULT_PROJECT_NAME",
    "ProjectIntakeConfig",
    "ProjectIntakeError",
    "ProjectNotFoundError",
    "ProjectStore",
    "ProjectWorkspaceError",
    "validate_archive_filename",
]
