"""Pluggable isolated runner backends (venv | docker | podman) & artifact store."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import SpineConfig
from .errors import ConfigError, GuardError
from .git_ops import rmtree_force, show_file
from .guard import is_binary_file, sha256_bytes, sha256_file

INPUT_REF_RE = re.compile(r"^runs/([0-9a-f]{7,40})/outputs(?:/(.+))?$")


@dataclass(frozen=True)
class HydratedInput:
    ref: str
    run_id: str
    subpath: str
    host_dir: Path
    workspace_rel: str
    files: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class RunResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    runner_info: dict[str, Any]
    metrics: dict[str, Any] | None
    raw_outputs_dir: Path
    staging_root: Path


def _chmod_readonly(path: Path) -> None:
    try:
        if path.is_dir():
            for root, _dirs, files in os.walk(path):
                rp = Path(root)
                for name in files:
                    fp = rp / name
                    try:
                        os.chmod(fp, 0o444)
                    except OSError:
                        pass
        elif path.is_file():
            os.chmod(path, 0o444)
    except OSError:
        pass


def _copy_readonly_tree(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames.sort()
        filenames.sort()
        dp = Path(dirpath)
        rel_dir = dp.relative_to(src)
        out_dir = dst / rel_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        for name in filenames:
            src_f = dp / name
            dst_f = out_dir / name
            shutil.copy2(src_f, dst_f)
            try:
                os.chmod(dst_f, 0o444)
            except OSError:
                pass


def parse_input_ref(ref: str) -> tuple[str, str]:
    clean = ref.strip().replace("\\", "/").strip("/")
    m = INPUT_REF_RE.match(clean)
    if not m:
        raise GuardError(
            f"Invalid --input reference {ref!r}; expected 'runs/<run-id>/outputs' (optional subpath)"
        )
    run_id = m.group(1)
    subpath = m.group(2) or ""
    if ".." in subpath.split("/"):
        raise GuardError(f"Path traversal forbidden in --input reference: {ref!r}")
    return run_id, subpath


def store_run_outputs(
    raw_outputs_dir: Path,
    git_outputs_dir: Path,
    artifact_outputs_dir: Path,
    size_guard_bytes: int,
) -> list[dict[str, Any]]:
    """Classify run outputs into Git-committed small text vs 0444 artifact store."""
    manifest: list[dict[str, Any]] = []
    if not raw_outputs_dir.is_dir():
        return manifest

    for dirpath, dirnames, filenames in os.walk(raw_outputs_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()
        dp = Path(dirpath)
        for name in filenames:
            fp = dp / name
            if fp.is_symlink() or not fp.is_file():
                continue
            rel = fp.relative_to(raw_outputs_dir).as_posix()
            size_bytes = fp.stat().st_size
            digest = sha256_file(fp)
            binary = is_binary_file(fp)
            if binary or size_bytes > size_guard_bytes:
                target = artifact_outputs_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(fp, target)
                try:
                    os.chmod(target, 0o444)
                except OSError:
                    pass
                stored_in = "artifact_store"
            else:
                target = git_outputs_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(fp, target)
                stored_in = "git"
            manifest.append(
                {
                    "path": rel,
                    "size_bytes": size_bytes,
                    "sha256": digest,
                    "binary": binary,
                    "stored_in": stored_in,
                }
            )
    manifest.sort(key=lambda item: item["path"])
    return manifest


def hydrate_declared_inputs(
    registratur_path: Path,
    akte_id: str,
    inputs: list[str],
    runs_by_id: dict[str, dict[str, Any]],
    artifact_root: Path,
    staging_inputs_root: Path,
) -> tuple[list[HydratedInput], list[dict[str, Any]]]:
    """Materialize declared `--input runs/<id>/outputs` read-only with SHA-256 verification."""
    hydrated: list[HydratedInput] = []
    manifest_records: list[dict[str, Any]] = []
    seen_runs: dict[str, HydratedInput] = {}

    for raw_ref in inputs:
        req_prefix, subpath = parse_input_ref(raw_ref)
        # Match full or unambiguous short run_id within THIS Akte only.
        matches = [rid for rid in runs_by_id if rid == req_prefix or rid.startswith(req_prefix)]
        if len(matches) != 1:
            raise GuardError(
                f"--input run reference {raw_ref!r} did not uniquely match a run in Akte {akte_id} "
                f"(matches: {matches})"
            )
        run_id = matches[0]
        run_info = runs_by_id[run_id]
        if run_info.get("status") != "closed":
            raise GuardError(f"--input references unclosed run {run_id}")
        meta = run_info.get("meta")
        c_post = run_info.get("c_post")
        if not isinstance(meta, dict) or not c_post:
            raise GuardError(f"--input run {run_id} is missing meta.json or C_post commit")

        outputs_meta: list[dict[str, Any]] = meta.get("outputs") or []
        if subpath:
            selected = [
                e for e in outputs_meta if e["path"] == subpath or e["path"].startswith(f"{subpath}/")
            ]
            if not selected:
                raise GuardError(
                    f"--input subpath {subpath!r} not found in outputs of run {run_id}"
                )
        else:
            selected = list(outputs_meta)

        host_dir = staging_inputs_root / run_id / "outputs"
        host_dir.mkdir(parents=True, exist_ok=True)
        verified_files: list[dict[str, Any]] = []

        for entry in selected:
            rel = str(entry["path"]).replace("\\", "/")
            expected_sha = str(entry["sha256"]).lower()
            expected_size = int(entry["size_bytes"])
            stored_in = entry.get("stored_in", "git")

            dst = (host_dir / rel).resolve()
            try:
                dst.relative_to(host_dir.resolve())
            except ValueError as exc:
                raise GuardError(f"Output path escape attempt in {run_id}: {rel}") from exc
            dst.parent.mkdir(parents=True, exist_ok=True)

            if stored_in == "git":
                blob = show_file(
                    registratur_path, c_post, f"runs/{run_id}/outputs/{rel}", binary=True
                )
                if blob is None:
                    raise GuardError(
                        f"Declared input missing from Git for run {run_id}: {rel}"
                    )
                if len(blob) != expected_size or sha256_bytes(blob) != expected_sha:
                    raise GuardError(
                        f"SHA-256 or size drift in Git input {run_id}/outputs/{rel}"
                    )
                if dst.exists():
                    os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
                dst.write_bytes(blob)
            elif stored_in == "artifact_store":
                src = artifact_root / akte_id / run_id / "outputs" / rel
                if not src.is_file():
                    raise GuardError(
                        f"Declared artifact_store input missing for run {run_id}: {src}"
                    )
                actual_size = src.stat().st_size
                actual_sha = sha256_file(src)
                if actual_size != expected_size or actual_sha.lower() != expected_sha:
                    raise GuardError(
                        f"SHA-256 or size drift in artifact_store input {run_id}/outputs/{rel}"
                    )
                if dst.exists():
                    os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
                shutil.copy2(src, dst)
            else:
                raise GuardError(f"Unknown stored_in value {stored_in!r} for {run_id}/{rel}")

            try:
                os.chmod(dst, 0o444)
            except OSError:
                pass
            verified_files.append(
                {
                    "path": rel,
                    "size_bytes": expected_size,
                    "sha256": expected_sha,
                    "stored_in": stored_in,
                }
            )

        ws_rel = f"runs/{run_id}/outputs"
        if run_id not in seen_runs:
            h_in = HydratedInput(
                ref=raw_ref,
                run_id=run_id,
                subpath=subpath,
                host_dir=host_dir,
                workspace_rel=ws_rel,
                files=verified_files,
            )
            hydrated.append(h_in)
            seen_runs[run_id] = h_in
        manifest_records.append(
            {
                "ref": raw_ref,
                "run_id": run_id,
                "subpath": subpath,
                "files": verified_files,
            }
        )

    return hydrated, manifest_records


def _build_env_digest(backend: str, extra: dict[str, Any]) -> str:
    payload = {
        "backend": backend,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": sys.version,
        **extra,
    }
    return sha256_bytes(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _read_metrics_file(raw_outputs_dir: Path, workspace_dir: Path) -> dict[str, Any] | None:
    for candidate in (raw_outputs_dir / "metrics.json", workspace_dir / "metrics.json"):
        if candidate.is_file():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
            if isinstance(data, dict):
                # Ensure metrics.json is also mirrored into raw_outputs_dir if written at workspace root.
                if candidate.parent == workspace_dir and not (raw_outputs_dir / "metrics.json").exists():
                    raw_outputs_dir.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(candidate, raw_outputs_dir / "metrics.json")
                return data
    return None


def _copy_workspace_inputs(source_repo: Path, workspace_dir: Path, akte_dir: str) -> None:
    for lock_name in ("pyproject.toml", "uv.lock", "requirements.txt"):
        src = source_repo / lock_name
        if src.is_file():
            shutil.copy2(src, workspace_dir / lock_name)
    for rel in ("code", f"akten/{akte_dir}/01_reskript.md", f"akten/{akte_dir}/03_konzept"):
        src = source_repo / rel
        if not src.exists():
            continue
        dst = workspace_dir / rel
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        elif src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


class RunnerBackend(ABC):
    """Abstract isolated execution backend."""

    def __init__(self, config: SpineConfig) -> None:
        self.config = config

    @abstractmethod
    def execute(
        self,
        *,
        source_repo: Path,
        akte_dir: str,
        command: list[str],
        hydrated_inputs: list[HydratedInput],
        verschlusssache_dir: Path | None = None,
        timeout_s: int | None = None,
    ) -> RunResult:
        raise NotImplementedError


class VenvRunner(RunnerBackend):
    """Isolated local subprocess runner using a configured Python venv (or current interpreter)."""

    def _effective_python(self) -> str:
        return self.config.venv_python or sys.executable

    def _resolve_command(self, command: list[str]) -> list[str]:
        if not command:
            raise ConfigError("Runner command cannot be empty")
        first = command[0].lower()
        if first in {"python", "python3"}:
            return [self._effective_python(), *command[1:]]
        return list(command)

    def _build_env(
        self,
        tmp_dir: Path,
        output_dir: Path,
        vault_mount: Path,
        verschlusssache_mount: Path | None,
    ) -> dict[str, str]:
        allow_keys = ("PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "LANG", "LC_ALL", "TZ")
        env: dict[str, str] = {}
        for k in allow_keys:
            if k in os.environ:
                env[k] = os.environ[k]
        env.update(self.config.runner_global_cache_env)
        env["TMPDIR"] = str(tmp_dir)
        env["TEMP"] = str(tmp_dir)
        env["TMP"] = str(tmp_dir)
        env["JR_TMP_DIR"] = str(tmp_dir)
        env["JR_OUTPUT_DIR"] = str(output_dir)
        env["IK_EINGANG_DIR"] = str(vault_mount)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUTF8"] = "1"
        if verschlusssache_mount is not None:
            env["IK_VERSCHLUSSSACHE_DIR"] = str(verschlusssache_mount)
        return env

    def execute(
        self,
        *,
        source_repo: Path,
        akte_dir: str,
        command: list[str],
        hydrated_inputs: list[HydratedInput],
        verschlusssache_dir: Path | None = None,
        timeout_s: int | None = None,
    ) -> RunResult:
        self.config.work_root.mkdir(parents=True, exist_ok=True)
        staging_root = Path(tempfile.mkdtemp(prefix="ik_run_", dir=str(self.config.work_root)))
        workspace_dir = staging_root / "workspace"
        workspace_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir = staging_root / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        raw_outputs_dir = staging_root / "outputs"
        raw_outputs_dir.mkdir(parents=True, exist_ok=True)

        _copy_readonly_tree(self.config.vault_path, workspace_dir / "eingang")
        vault_mount = workspace_dir / "eingang"

        vs_mount: Path | None = None
        if verschlusssache_dir is not None:
            vs_mount = workspace_dir / "verschlusssache"
            _copy_readonly_tree(verschlusssache_dir, vs_mount)

        _copy_workspace_inputs(source_repo, workspace_dir, akte_dir)

        for hin in hydrated_inputs:
            dst = workspace_dir / hin.workspace_rel
            _copy_readonly_tree(hin.host_dir, dst)

        eff_cmd = self._resolve_command(command)
        env = self._build_env(tmp_dir, raw_outputs_dir, vault_mount, vs_mount)

        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                eff_cmd,
                cwd=str(workspace_dir),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            exit_code = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            exit_code = 124
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            stderr = (exc.stderr if isinstance(exc.stderr, str) else "") + "\nExecution timed out."
        except OSError as exc:
            exit_code = 127
            stdout = ""
            stderr = f"Failed to launch command {eff_cmd!r}: {exc}\n"
        duration_s = round(time.monotonic() - t0, 4)

        metrics = _read_metrics_file(raw_outputs_dir, workspace_dir)
        py_bin = self._effective_python()
        runner_info = {
            "backend": "venv",
            "python": py_bin,
            "platform": platform.platform(),
            "env_hash": _build_env_digest("venv", {"venv_python": py_bin}),
        }
        return RunResult(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_s=duration_s,
            runner_info=runner_info,
            metrics=metrics,
            raw_outputs_dir=raw_outputs_dir,
            staging_root=staging_root,
        )


class ContainerRunner(RunnerBackend):
    """Docker / Podman isolated container runner backend."""

    def __init__(self, config: SpineConfig, engine: str) -> None:
        super().__init__(config)
        if engine not in {"docker", "podman"}:
            raise ConfigError(f"Unsupported container engine: {engine!r}")
        self.engine = engine

    def build_command(
        self,
        *,
        workspace_dir: Path,
        tmp_dir: Path,
        raw_outputs_dir: Path,
        command: list[str],
        hydrated_inputs: list[HydratedInput],
        verschlusssache_dir: Path | None = None,
    ) -> list[str]:
        """Build container CLI invocation (network disabled, vault & inputs read-only)."""
        cmd = [
            self.engine,
            "run",
            "--rm",
            "--network=none",
            "-w",
            "/workspace",
            "-v",
            f"{workspace_dir.resolve()}:/workspace:rw",
            "-v",
            f"{self.config.vault_path.resolve()}:/workspace/eingang:ro",
            "-v",
            f"{tmp_dir.resolve()}:/workspace/.jr_tmp:rw",
            "-v",
            f"{raw_outputs_dir.resolve()}:/workspace/.jr_outputs:rw",
            "-e",
            "TMPDIR=/workspace/.jr_tmp",
            "-e",
            "JR_TMP_DIR=/workspace/.jr_tmp",
            "-e",
            "JR_OUTPUT_DIR=/workspace/.jr_outputs",
            "-e",
            "IK_EINGANG_DIR=/workspace/eingang",
        ]
        for hin in hydrated_inputs:
            container_path = f"/workspace/{hin.workspace_rel}"
            cmd.extend(["-v", f"{hin.host_dir.resolve()}:{container_path}:ro"])
        if verschlusssache_dir is not None:
            cmd.extend(
                [
                    "-v",
                    f"{verschlusssache_dir.resolve()}:/workspace/verschlusssache:ro",
                    "-e",
                    "IK_VERSCHLUSSSACHE_DIR=/workspace/verschlusssache",
                ]
            )
        for k, v in sorted(self.config.runner_global_cache_env.items()):
            cmd.extend(["-e", f"{k}={v}"])
        cmd.append(self.config.runner_image)
        cmd.extend(command)
        return cmd

    def execute(
        self,
        *,
        source_repo: Path,
        akte_dir: str,
        command: list[str],
        hydrated_inputs: list[HydratedInput],
        verschlusssache_dir: Path | None = None,
        timeout_s: int | None = None,
    ) -> RunResult:
        self.config.work_root.mkdir(parents=True, exist_ok=True)
        staging_root = Path(tempfile.mkdtemp(prefix="ik_crun_", dir=str(self.config.work_root)))
        workspace_dir = staging_root / "workspace"
        workspace_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir = staging_root / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        raw_outputs_dir = staging_root / "outputs"
        raw_outputs_dir.mkdir(parents=True, exist_ok=True)

        _copy_workspace_inputs(source_repo, workspace_dir, akte_dir)
        argv = self.build_command(
            workspace_dir=workspace_dir,
            tmp_dir=tmp_dir,
            raw_outputs_dir=raw_outputs_dir,
            command=command,
            hydrated_inputs=hydrated_inputs,
            verschlusssache_dir=verschlusssache_dir,
        )

        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            exit_code = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            exit_code = 124
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            stderr = (exc.stderr if isinstance(exc.stderr, str) else "") + "\nExecution timed out."
        except OSError as exc:
            exit_code = 127
            stdout = ""
            stderr = f"Failed to launch container engine {self.engine!r}: {exc}\n"
        duration_s = round(time.monotonic() - t0, 4)

        metrics = _read_metrics_file(raw_outputs_dir, workspace_dir)
        runner_info = {
            "backend": self.engine,
            "image": self.config.runner_image,
            "platform": platform.platform(),
            "env_hash": _build_env_digest(self.engine, {"image": self.config.runner_image}),
        }
        return RunResult(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_s=duration_s,
            runner_info=runner_info,
            metrics=metrics,
            raw_outputs_dir=raw_outputs_dir,
            staging_root=staging_root,
        )


def create_runner(config: SpineConfig) -> RunnerBackend:
    if config.runner_backend == "venv":
        return VenvRunner(config)
    if config.runner_backend in {"docker", "podman"}:
        return ContainerRunner(config, config.runner_backend)
    raise ConfigError(f"Unsupported runner_backend: {config.runner_backend!r}")


def cleanup_staging(staging_root: Path) -> None:
    rmtree_force(staging_root)
