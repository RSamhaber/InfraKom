"""Snapshot allowlist, size/binary guard, and safe tar.gz packing/unpacking."""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any

from .errors import GuardError

ALLOWED_ROOT_LOCKFILES = frozenset({"pyproject.toml", "uv.lock", "requirements.txt"})

BINARY_EXTENSIONS = frozenset(
    {
        ".npy",
        ".npz",
        ".tif",
        ".tiff",
        ".asdf",
        ".fits",
        ".fit",
        ".h5",
        ".hdf5",
        ".zarr",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".webp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".whl",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".dat",
        ".parquet",
        ".feather",
        ".pkl",
        ".pickle",
        ".pt",
        ".pth",
        ".onnx",
        ".gguf",
        ".nwb",
        ".pyc",
        ".pyo",
    }
)

IGNORED_DIR_NAMES = frozenset({"__pycache__", ".pytest_cache", ".git", ".venv", ".mypy_cache"})
IGNORED_FILE_SUFFIXES = frozenset({".pyc", ".pyo"})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_ignored_path(rel_posix: str) -> bool:
    parts = PurePosixPath(rel_posix).parts
    if any(part in IGNORED_DIR_NAMES for part in parts):
        return True
    lower = rel_posix.lower()
    return any(lower.endswith(sfx) for sfx in IGNORED_FILE_SUFFIXES)


def is_binary_bytes(sample: bytes, filename: str) -> bool:
    lower = filename.lower()
    if any(lower.endswith(ext) for ext in BINARY_EXTENSIONS):
        return True
    return b"\x00" in sample[:8192]


def is_binary_file(path: Path) -> bool:
    lower = path.name.lower()
    if any(lower.endswith(ext) for ext in BINARY_EXTENSIONS):
        return True
    with path.open("rb") as fh:
        chunk = fh.read(8192)
    return b"\x00" in chunk


def normalize_member_path(raw_name: str) -> str:
    """Validate and normalize a tar member path (no absolute paths, no '..')."""
    if not raw_name or "\x00" in raw_name:
        raise GuardError(f"Invalid snapshot path: {raw_name!r}")
    replaced = raw_name.replace("\\", "/")
    if replaced.startswith("/") or (len(replaced) >= 2 and replaced[1] == ":"):
        raise GuardError(f"Absolute path forbidden in snapshot: {raw_name!r}")
    norm = posixpath.normpath(replaced)
    if norm in {".", ""} or norm == ".." or norm.startswith("../") or "/../" in f"/{norm}/":
        raise GuardError(f"Path traversal forbidden in snapshot: {raw_name!r}")
    return norm


def is_allowed_snapshot_path(rel_posix: str, akte_dir: str) -> bool:
    """Allow only Konzipist-writable paths: `code/`, `akten/<akte_dir>/03_konzept/`, and root lockfiles."""
    if not rel_posix or rel_posix.startswith("/") or ".." in rel_posix.split("/"):
        return False
    if rel_posix in ALLOWED_ROOT_LOCKFILES:
        return True
    if rel_posix.startswith("code/") and len(rel_posix) > len("code/"):
        return True
    konzept_prefix = f"akten/{akte_dir}/03_konzept/"
    if rel_posix.startswith(konzept_prefix) and len(rel_posix) > len(konzept_prefix):
        return True
    return False


def pack_guarded_snapshot(
    project_dir: Path,
    akte_dir: str,
    size_guard_bytes: int,
    *,
    strict: bool = False,
) -> tuple[bytes, str, list[dict[str, Any]]]:
    """Pack Konzipist-writable files into a deterministic tar.gz snapshot.

    Excludes binaries and files > `size_guard_bytes` into `excluded_files`
    (or raises `GuardError` when `strict=True`).
    """
    root = project_dir.resolve()
    candidates: list[tuple[str, Path]] = []

    for lock_name in sorted(ALLOWED_ROOT_LOCKFILES):
        p = root / lock_name
        if p.is_file() or p.is_symlink():
            candidates.append((lock_name, p))

    for sub in ("code", f"akten/{akte_dir}/03_konzept"):
        sub_dir = root / sub
        if not sub_dir.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(sub_dir, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIR_NAMES)
            filenames.sort()
            dp = Path(dirpath)
            for fname in filenames:
                fp = dp / fname
                rel = fp.relative_to(root).as_posix()
                if is_ignored_path(rel):
                    continue
                candidates.append((rel, fp))

    candidates.sort(key=lambda item: item[0])

    buf = io.BytesIO()
    excluded: list[dict[str, Any]] = []
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        for rel, fp in candidates:
            if not is_allowed_snapshot_path(rel, akte_dir):
                raise GuardError(f"Disallowed path in snapshot packer: {rel}")
            if fp.is_symlink():
                reason = "symlink"
                if strict:
                    raise GuardError(f"Snapshot guard refused symlink: {rel}")
                excluded.append({"path": rel, "size_bytes": 0, "sha256": None, "reason": reason})
                continue
            if not fp.is_file():
                continue
            size_bytes = fp.stat().st_size
            if size_bytes > size_guard_bytes:
                digest = sha256_file(fp)
                if strict:
                    raise GuardError(
                        f"Snapshot guard refused oversized file {rel} ({size_bytes} > {size_guard_bytes} bytes)"
                    )
                excluded.append(
                    {
                        "path": rel,
                        "size_bytes": size_bytes,
                        "sha256": digest,
                        "reason": f"exceeds_size_guard_{size_guard_bytes}",
                    }
                )
                continue
            data = fp.read_bytes()
            if is_binary_bytes(data, fp.name):
                digest = sha256_bytes(data)
                if strict:
                    raise GuardError(f"Snapshot guard refused binary file: {rel}")
                excluded.append(
                    {
                        "path": rel,
                        "size_bytes": len(data),
                        "sha256": digest,
                        "reason": "binary_file",
                    }
                )
                continue
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))

    tar_bytes = buf.getvalue()
    return tar_bytes, sha256_bytes(tar_bytes), excluded


def _clear_dir_contents(directory: Path) -> None:
    if not directory.is_dir():
        return
    for child in sorted(directory.iterdir(), reverse=True):
        if child.is_dir() and not child.is_symlink():
            _clear_dir_contents(child)
            child.rmdir()
        else:
            child.unlink(missing_ok=True)


def unpack_validated_snapshot(
    tar_bytes: bytes,
    dest_dir: Path,
    akte_dir: str,
    *,
    size_guard_bytes: int,
    max_snapshot_bytes: int,
) -> list[str]:
    """Validate and unpack a Konzipist snapshot onto a Node 2 staging clone.

    Defense-in-depth: never uses `extractall()`, strictly enforces allowlist,
    rejects symlinks/hardlinks/devices/traversal/binaries/oversized entries,
    and replaces ONLY `code/`, `akten/<akte_dir>/03_konzept/`, and included lockfiles.
    """
    if len(tar_bytes) > max_snapshot_bytes:
        raise GuardError(
            f"Snapshot archive exceeds max_snapshot_bytes ({len(tar_bytes)} > {max_snapshot_bytes})"
        )

    staged_files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk():
                    raise GuardError(f"Link entry forbidden in snapshot: {member.name!r}")
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise GuardError(f"Special device entry forbidden in snapshot: {member.name!r}")
                if member.isdir():
                    continue
                if not member.isreg():
                    raise GuardError(f"Non-regular file forbidden in snapshot: {member.name!r}")

                rel = normalize_member_path(member.name)
                if not is_allowed_snapshot_path(rel, akte_dir):
                    raise GuardError(
                        f"Disallowed path in Konzipist snapshot (allowlist violation): {rel}"
                    )
                if member.size > size_guard_bytes:
                    raise GuardError(
                        f"File exceeds size_guard_bytes in snapshot: {rel} ({member.size} > {size_guard_bytes})"
                    )
                fh = tf.extractfile(member)
                if fh is None:
                    raise GuardError(f"Cannot read snapshot member: {rel}")
                data = fh.read(size_guard_bytes + 1)
                if len(data) > size_guard_bytes:
                    raise GuardError(f"File grew beyond size_guard_bytes while reading: {rel}")
                if is_binary_bytes(data, rel):
                    raise GuardError(f"Binary file forbidden in snapshot: {rel}")
                if rel in staged_files:
                    raise GuardError(f"Duplicate path in snapshot: {rel}")
                staged_files[rel] = data
    except tarfile.TarError as exc:
        raise GuardError(f"Corrupt tar.gz snapshot: {exc}") from exc

    dest_root = dest_dir.resolve()
    # Replace code/ and 03_konzept/ cleanly so removed files are reflected in C_pre.
    for sub in ("code", f"akten/{akte_dir}/03_konzept"):
        sub_path = (dest_root / sub).resolve()
        try:
            sub_path.relative_to(dest_root)
        except ValueError as exc:
            raise GuardError(f"Staging destination escape attempt: {sub}") from exc
        if sub_path.is_dir():
            _clear_dir_contents(sub_path)

    written: list[str] = []
    for rel in sorted(staged_files):
        target = (dest_root / rel).resolve()
        try:
            target.relative_to(dest_root)
        except ValueError as exc:
            raise GuardError(f"Snapshot destination escape attempt: {rel}") from exc
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(staged_files[rel])
        written.append(rel)
    return written
