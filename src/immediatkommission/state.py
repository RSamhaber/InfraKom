"""Host-side Clerk state (never committed into Akte, never leaked to Lynkeus)."""

from __future__ import annotations

import contextlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .errors import ConfigError

STATE_FILENAME = "clerk_state.json"
STATE_SCHEMA_VERSION = 1

try:
    import fcntl as _fcntl  # type: ignore[import-not-found]
except ImportError:
    _fcntl = None

try:
    import msvcrt as _msvcrt  # type: ignore[import-not-found]
except ImportError:
    _msvcrt = None


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def default_state() -> dict[str, Any]:
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "mode": "calibration",
        "completed_akten": 0,
        "lynkeus_calibrated": False,
        "calibration_notes": "",
        "akten": {},
    }


def default_akte_state(akte_id: str, akte_dir: str = "", confirmatory: bool = True) -> dict[str, Any]:
    return {
        "akte_id": akte_id,
        "akte_dir": akte_dir,
        "confirmatory": confirmatory,
        "state": "BEARBEITUNG",
        "vorlagen_count": 0,
        "korreferate_count": 0,
        "strikes": 0,
        "active_vorlage": None,
        "active_c_vorlage": None,
        "placet_c_vorlage": None,
        "staged_bundles": [],
        "unsealings": [],
        "last_impasse_tag": None,
        "updated_at": utc_now_iso(),
    }


def state_file_path(state_dir: Path) -> Path:
    return state_dir.resolve() / STATE_FILENAME


def load_state(state_dir: Path) -> dict[str, Any]:
    path = state_file_path(state_dir)
    if not path.is_file():
        return default_state()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to load Clerk state {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Clerk state root must be a JSON object: {path}")
    data.setdefault("schema_version", STATE_SCHEMA_VERSION)
    data.setdefault("mode", "calibration")
    data.setdefault("completed_akten", 0)
    data.setdefault("lynkeus_calibrated", False)
    data.setdefault("calibration_notes", "")
    data.setdefault("akten", {})
    return data


def save_state(state_dir: Path, data: dict[str, Any]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_file_path(state_dir)
    tmp = path.with_suffix(".json.tmp")
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, path)
    return path


def get_or_create_akte_state(
    data: dict[str, Any],
    akte_id: str,
    *,
    akte_dir: str = "",
    confirmatory: bool = True,
) -> dict[str, Any]:
    akten = data.setdefault("akten", {})
    entry = akten.get(akte_id)
    if not isinstance(entry, dict):
        entry = default_akte_state(akte_id, akte_dir=akte_dir, confirmatory=confirmatory)
        akten[akte_id] = entry
    else:
        if akte_dir and not entry.get("akte_dir"):
            entry["akte_dir"] = akte_dir
        entry.setdefault("confirmatory", confirmatory)
        entry.setdefault("state", "BEARBEITUNG")
        entry.setdefault("vorlagen_count", 0)
        entry.setdefault("korreferate_count", 0)
        entry.setdefault("strikes", 0)
        entry.setdefault("active_vorlage", None)
        entry.setdefault("active_c_vorlage", None)
        entry.setdefault("placet_c_vorlage", None)
        entry.setdefault("staged_bundles", [])
        entry.setdefault("unsealings", [])
        entry.setdefault("last_impasse_tag", None)
    return entry


@contextlib.contextmanager
def akte_lock(state_dir: Path, akte_id: str) -> Iterator[None]:
    """Cross-platform advisory file lock serializing Spine writes per Akte."""
    locks_dir = state_dir.resolve() / "locks"
    locks_dir.mkdir(parents=True, exist_ok=True)
    lock_path = locks_dir / f"{akte_id}.lock"
    fh = lock_path.open("a+b")
    try:
        if _fcntl is not None:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
        elif _msvcrt is not None:
            fh.seek(0)
            if fh.tell() == 0:
                fh.write(b"\x00")
                fh.flush()
            fh.seek(0)
            _msvcrt.locking(fh.fileno(), _msvcrt.LK_LOCK, 1)
        yield
    finally:
        try:
            if _fcntl is not None:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
            elif _msvcrt is not None:
                fh.seek(0)
                _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        fh.close()
