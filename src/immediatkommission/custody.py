"""Deterministic raw-data custody manifest generation & strict verification."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import CustodyError

MANIFEST_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class CustodyReport:
    ok: bool
    checked_files: int
    manifest_sha256: str
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_files": self.checked_files,
            "manifest_sha256": self.manifest_sha256,
            "errors": list(self.errors),
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _canonical_manifest_hash(files: list[dict[str, Any]]) -> str:
    payload = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _symlink_target_str(path: Path) -> str | None:
    if not path.is_symlink():
        return None
    raw = os.readlink(path)
    return raw.replace("\\", "/")


def build_custody_manifest(vault_dir: Path) -> dict[str, Any]:
    """Walk `vault_dir` deterministically and hash every file and symlink target."""
    root = vault_dir.resolve()
    if not root.is_dir():
        raise CustodyError(f"Vault directory does not exist: {root}")

    entries: list[dict[str, Any]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        dp = Path(dirpath)
        for name in filenames:
            full = dp / name
            rel = full.relative_to(root).as_posix()
            sym = _symlink_target_str(full)
            try:
                st = full.stat()
                size_bytes = st.st_size
                digest = _sha256_file(full)
            except OSError as exc:
                raise CustodyError(f"Cannot read custody entry {rel}: {exc}") from exc
            entries.append(
                {
                    "path": rel,
                    "size_bytes": size_bytes,
                    "sha256": digest,
                    "symlink_target": sym,
                }
            )

    entries.sort(key=lambda item: item["path"])
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "file_count": len(entries),
        "manifest_sha256": _canonical_manifest_hash(entries),
        "files": entries,
    }


def verify_custody_manifest(
    vault_dir: Path,
    manifest: dict[str, Any],
    *,
    strict: bool = True,
) -> CustodyReport:
    """Verify every single entry in `manifest` against `vault_dir`.

    Never silently skips missing, replaced, or drifted files.
    """
    errors: list[str] = []
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        msg = "Invalid custody_manifest.json structure (expected 'files' list)"
        if strict:
            raise CustodyError(msg)
        return CustodyReport(ok=False, checked_files=0, manifest_sha256="", errors=[msg])

    root = vault_dir.resolve()
    if not root.is_dir():
        msg = f"Vault directory does not exist: {root}"
        if strict:
            raise CustodyError(msg)
        return CustodyReport(ok=False, checked_files=0, manifest_sha256="", errors=[msg])

    files: list[dict[str, Any]] = manifest["files"]
    expected_manifest_hash = str(manifest.get("manifest_sha256") or "")
    computed_manifest_hash = _canonical_manifest_hash(files)
    if expected_manifest_hash and expected_manifest_hash != computed_manifest_hash:
        errors.append(
            f"manifest_sha256 mismatch: expected {expected_manifest_hash}, computed {computed_manifest_hash}"
        )

    for idx, entry in enumerate(files):
        if not isinstance(entry, dict) or "path" not in entry or "sha256" not in entry:
            errors.append(f"Malformed custody entry at index {idx}")
            continue
        rel = str(entry["path"]).replace("\\", "/")
        if rel.startswith("/") or ".." in rel.split("/"):
            errors.append(f"Unsafe path in custody manifest: {rel}")
            continue
        target = root / rel
        if not target.exists() and not target.is_symlink():
            errors.append(f"Missing custody file: {rel}")
            continue

        expected_sym = entry.get("symlink_target")
        actual_sym = _symlink_target_str(target)
        if expected_sym != actual_sym:
            errors.append(
                f"Symlink target drift for {rel}: expected {expected_sym!r}, got {actual_sym!r}"
            )
            continue

        try:
            st = target.stat()
            actual_size = st.st_size
            actual_sha = _sha256_file(target)
        except OSError as exc:
            errors.append(f"Unreadable custody file {rel}: {exc}")
            continue

        if "size_bytes" in entry and int(entry["size_bytes"]) != actual_size:
            errors.append(
                f"Size mismatch for {rel}: expected {entry['size_bytes']}, got {actual_size}"
            )
            continue
        if str(entry["sha256"]).lower() != actual_sha.lower():
            errors.append(
                f"SHA-256 mismatch for {rel}: expected {entry['sha256']}, got {actual_sha}"
            )

    report = CustodyReport(
        ok=len(errors) == 0,
        checked_files=len(files),
        manifest_sha256=computed_manifest_hash,
        errors=errors,
    )
    if strict and not report.ok:
        raise CustodyError("Custody verification failed: " + "; ".join(errors))
    return report
