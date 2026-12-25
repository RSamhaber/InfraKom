"""Parameterized configuration loading (TOML + IK_* env overrides).

Zero hardcoded host paths anywhere in the package.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ConfigError

VALID_RUNNER_BACKENDS = frozenset({"venv", "docker", "podman"})
DEFAULT_SIZE_GUARD_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024  # 64 MiB


def _resolve_path(raw: str | Path, base_dir: Path | None = None) -> Path:
    p = Path(raw).expanduser()
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    return p.resolve()


def _parse_int(raw: Any, name: str, minimum: int = 1) -> int:
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid integer for {name}: {raw!r}") from exc
    if val < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {val}")
    return val


def _load_toml_file(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except OSError as exc:
        raise ConfigError(f"Cannot read config file {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Config root must be a TOML table: {path}")
    return data


@dataclass(frozen=True)
class SpineConfig:
    """Node 2 Spine configuration."""

    registratur_path: Path
    vault_path: Path
    verschlusssache_path: Path
    allowed_signers_path: Path
    state_dir: Path
    work_root: Path
    runner_backend: str = "venv"
    runner_image: str = ""
    venv_python: str = ""
    runner_global_cache_env: dict[str, str] = field(default_factory=dict)
    size_guard_bytes: int = DEFAULT_SIZE_GUARD_BYTES
    max_snapshot_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES
    minister_principal: str = "minister@immediatkommission.local"
    default_git_author_name: str = "Immediat Spine"
    default_git_author_email: str = "spine@kanzlei.local"
    config_path: Path | None = None

    def artifact_root(self) -> Path:
        return self.work_root / "run_outputs"


@dataclass(frozen=True)
class ClientConfig:
    """Node 1 thin client (`jr`) configuration."""

    ssh_target: str = ""
    ssh_key: Path | None = None
    ssh_port: int = 22
    ssh_options: tuple[str, ...] = ()
    registratur_fetch_url: str = ""
    size_guard_bytes: int = DEFAULT_SIZE_GUARD_BYTES
    transport_command: tuple[str, ...] = ()
    config_path: Path | None = None


def _find_spine_config_path(explicit: Path | str | None) -> Path | None:
    if explicit is not None and str(explicit).strip():
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise ConfigError(f"Spine config file not found: {p}")
        return p
    env_path = os.environ.get("IK_SPINE_CONFIG", "").strip()
    if env_path:
        p = Path(env_path).expanduser().resolve()
        if not p.is_file():
            raise ConfigError(f"IK_SPINE_CONFIG points to missing file: {p}")
        return p
    local = Path.cwd() / "spine.toml"
    if local.is_file():
        return local.resolve()
    return None


def load_spine_config(path: Path | str | None = None) -> SpineConfig:
    cfg_path = _find_spine_config_path(path)
    raw: dict[str, Any] = _load_toml_file(cfg_path) if cfg_path else {}
    base_dir = cfg_path.parent if cfg_path else Path.cwd()

    def _req_path(key: str, env_name: str) -> Path:
        env_val = os.environ.get(env_name, "").strip()
        if env_val:
            return _resolve_path(env_val)
        toml_val = raw.get(key)
        if toml_val is None or str(toml_val).strip() == "":
            raise ConfigError(
                f"Missing required Spine config setting '{key}' (or env {env_name})."
            )
        return _resolve_path(str(toml_val), base_dir=base_dir)

    registratur_path = _req_path("registratur_path", "IK_REGISTRATUR_PATH")
    vault_path = _req_path("vault_path", "IK_VAULT_PATH")
    verschlusssache_path = _req_path("verschlusssache_path", "IK_VERSCHLUSSSACHE_PATH")
    allowed_signers_path = _req_path("allowed_signers_path", "IK_ALLOWED_SIGNERS_PATH")
    state_dir = _req_path("state_dir", "IK_STATE_DIR")
    work_root = _req_path("work_root", "IK_WORK_ROOT")

    backend = (
        os.environ.get("IK_RUNNER_BACKEND", "").strip()
        or str(raw.get("runner_backend", "venv")).strip()
    ).lower()
    if backend not in VALID_RUNNER_BACKENDS:
        raise ConfigError(
            f"Invalid runner_backend {backend!r}; expected one of {sorted(VALID_RUNNER_BACKENDS)}"
        )

    runner_image = (
        os.environ.get("IK_RUNNER_IMAGE", "").strip()
        or str(raw.get("runner_image", "")).strip()
    )
    if backend in {"docker", "podman"} and not runner_image:
        raise ConfigError(f"runner_image is required when runner_backend={backend!r}")

    venv_python = (
        os.environ.get("IK_VENV_PYTHON", "").strip()
        or str(raw.get("venv_python", "")).strip()
    )

    cache_raw = raw.get("runner_global_cache_env") or {}
    if not isinstance(cache_raw, dict):
        raise ConfigError("runner_global_cache_env must be a TOML table")
    cache_env = {str(k): str(v) for k, v in cache_raw.items()}

    size_guard = _parse_int(
        os.environ.get("IK_SIZE_GUARD_BYTES")
        or raw.get("size_guard_bytes", DEFAULT_SIZE_GUARD_BYTES),
        "size_guard_bytes",
        minimum=1,
    )
    max_snapshot = _parse_int(
        os.environ.get("IK_MAX_SNAPSHOT_BYTES")
        or raw.get("max_snapshot_bytes", DEFAULT_MAX_SNAPSHOT_BYTES),
        "max_snapshot_bytes",
        minimum=1024,
    )

    minister_principal = str(
        raw.get("minister_principal", "minister@immediatkommission.local")
    ).strip()
    default_author_name = str(
        raw.get("default_git_author_name", "Immediat Spine")
    ).strip()
    default_author_email = str(
        raw.get("default_git_author_email", "spine@kanzlei.local")
    ).strip()

    return SpineConfig(
        registratur_path=registratur_path,
        vault_path=vault_path,
        verschlusssache_path=verschlusssache_path,
        allowed_signers_path=allowed_signers_path,
        state_dir=state_dir,
        work_root=work_root,
        runner_backend=backend,
        runner_image=runner_image,
        venv_python=venv_python,
        runner_global_cache_env=cache_env,
        size_guard_bytes=size_guard,
        max_snapshot_bytes=max_snapshot,
        minister_principal=minister_principal,
        default_git_author_name=default_author_name,
        default_git_author_email=default_author_email,
        config_path=cfg_path,
    )


def _find_client_config_path(explicit: Path | str | None) -> Path | None:
    if explicit is not None and str(explicit).strip():
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise ConfigError(f"Client config file not found: {p}")
        return p
    env_path = os.environ.get("IK_CLIENT_CONFIG", "").strip()
    if env_path:
        p = Path(env_path).expanduser().resolve()
        if not p.is_file():
            raise ConfigError(f"IK_CLIENT_CONFIG points to missing file: {p}")
        return p
    local = Path.cwd() / "client.toml"
    if local.is_file():
        return local.resolve()
    return None


def load_client_config(path: Path | str | None = None) -> ClientConfig:
    cfg_path = _find_client_config_path(path)
    raw_root: dict[str, Any] = _load_toml_file(cfg_path) if cfg_path else {}
    raw = raw_root.get("client") if isinstance(raw_root.get("client"), dict) else raw_root
    base_dir = cfg_path.parent if cfg_path else Path.cwd()

    ssh_target = (
        os.environ.get("IK_SSH_TARGET", "").strip()
        or str(raw.get("ssh_target", "")).strip()
    )
    ssh_key_raw = (
        os.environ.get("IK_SSH_KEY", "").strip()
        or str(raw.get("ssh_key", "")).strip()
    )
    ssh_key = _resolve_path(ssh_key_raw, base_dir=base_dir) if ssh_key_raw else None

    ssh_port = _parse_int(
        os.environ.get("IK_SSH_PORT") or raw.get("ssh_port", 22),
        "ssh_port",
        minimum=1,
    )
    if ssh_port > 65535:
        raise ConfigError(f"ssh_port must be <= 65535, got {ssh_port}")

    ssh_options_raw = raw.get("ssh_options") or []
    if not isinstance(ssh_options_raw, list):
        raise ConfigError("ssh_options must be a list of strings")
    ssh_options = tuple(str(x) for x in ssh_options_raw)

    fetch_url = (
        os.environ.get("IK_REGISTRATUR_FETCH_URL", "").strip()
        or str(raw.get("registratur_fetch_url", "")).strip()
    )

    size_guard = _parse_int(
        os.environ.get("IK_SIZE_GUARD_BYTES")
        or raw.get("size_guard_bytes", DEFAULT_SIZE_GUARD_BYTES),
        "size_guard_bytes",
        minimum=1,
    )

    transport_raw = raw.get("transport_command") or []
    if not isinstance(transport_raw, list) or not all(
        isinstance(x, str) for x in transport_raw
    ):
        raise ConfigError("transport_command must be a list of strings")
    transport_command = tuple(transport_raw)

    if not transport_command and not ssh_target:
        raise ConfigError(
            "Client config must set ssh_target (or transport_command for local mode)."
        )

    return ClientConfig(
        ssh_target=ssh_target,
        ssh_key=ssh_key,
        ssh_port=ssh_port,
        ssh_options=ssh_options,
        registratur_fetch_url=fetch_url,
        size_guard_bytes=size_guard,
        transport_command=transport_command,
        config_path=cfg_path,
    )
