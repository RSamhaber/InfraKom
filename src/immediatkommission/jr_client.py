"""Node 1 thin client (`jr`) — packs guarded snapshot and submits over restricted SSH."""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from .config import ClientConfig, load_client_config
from .errors import ConfigError, ImmediatError, ProtocolError
from .git_ops import fetch_readonly, run_git
from .guard import pack_guarded_snapshot
from .protocol import SubmitRequest, read_response, write_request


def _infer_akte_id(project_dir: Path, explicit: str | None) -> str:
    if explicit and explicit.strip():
        return explicit.strip()
    env_akte = os.environ.get("IK_AKTE", "").strip()
    if env_akte:
        return env_akte
    res = run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=project_dir, check=False)
    if res.returncode == 0:
        branch = res.stdout.strip()
        if branch.startswith("akte/"):
            return branch[len("akte/") :]
    raise ConfigError(
        "Cannot determine Akte ID. Pass --akte YYYY-NNN, set IK_AKTE, or checkout branch akte/YYYY-NNN."
    )


def _find_akte_dir(project_dir: Path, akte_id: str) -> str:
    akten_dir = project_dir / "akten"
    if not akten_dir.is_dir():
        raise ConfigError(f"No akten/ directory in workspace: {project_dir}")
    prefix = f"{akte_id}_"
    matches = sorted(p.name for p in akten_dir.iterdir() if p.is_dir() and p.name.startswith(prefix))
    if len(matches) != 1:
        raise ConfigError(
            f"Expected exactly 1 directory matching akten/{prefix}* in {project_dir}, found: {matches}"
        )
    return matches[0]


def _build_transport_argv(cfg: ClientConfig) -> list[str]:
    if cfg.transport_command:
        return list(cfg.transport_command)
    argv = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"]
    if cfg.ssh_port != 22:
        argv.extend(["-p", str(cfg.ssh_port)])
    if cfg.ssh_key is not None:
        argv.extend(["-i", str(cfg.ssh_key)])
    argv.extend(cfg.ssh_options)
    argv.append(cfg.ssh_target)
    return argv


def _submit_via_transport(cfg: ClientConfig, req: SubmitRequest) -> dict:
    argv = _build_transport_argv(cfg)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise ProtocolError(f"Failed to launch transport {argv[0]!r}: {exc}") from exc

    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    try:
        write_request(proc.stdin, req)
        proc.stdin.close()
        response = read_response(proc.stdout)
        stderr_extra = proc.stderr.read().decode("utf-8", "replace")
        rc = proc.wait()
        if not response and rc != 0:
            raise ProtocolError(f"Transport exited with {rc}: {stderr_extra.strip()}")
        if stderr_extra.strip() and not response.get("ok"):
            response.setdefault("transport_stderr", stderr_extra.strip())
        return response
    except BrokenPipeError as exc:
        stderr_extra = proc.stderr.read().decode("utf-8", "replace")
        proc.wait()
        raise ProtocolError(
            f"Transport closed pipe unexpectedly: {stderr_extra.strip() or exc}"
        ) from exc


def _cmd_fetch(args: argparse.Namespace) -> int:
    project_dir = Path(args.project).resolve()
    cfg = load_client_config(args.config)
    if not cfg.registratur_fetch_url:
        raise ConfigError("registratur_fetch_url is not configured in client config")
    branch = f"akte/{args.akte}" if args.akte else None
    fetch_readonly(project_dir, cfg.registratur_fetch_url, branch=branch)
    target = branch or "akte/*"
    print(f"Fetched read-only refs ({target}) and tags from {cfg.registratur_fetch_url}")
    return 0


def _cmd_submit(args: argparse.Namespace) -> int:
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise ConfigError("Missing command to run after '--'")

    project_dir = Path(args.project).resolve()
    cfg = load_client_config(args.config)
    akte_id = _infer_akte_id(project_dir, args.akte)
    akte_dir = _find_akte_dir(project_dir, akte_id)

    tar_bytes, snap_sha, excluded = pack_guarded_snapshot(
        project_dir,
        akte_dir,
        cfg.size_guard_bytes,
        strict=args.strict_guard,
    )
    if excluded:
        print(
            f"[jr] Guard excluded {len(excluded)} file(s) (recorded in hash manifest).",
            file=sys.stderr,
        )

    note = args.message if args.message is not None else " ".join(cmd)
    req = SubmitRequest(
        akte_id=akte_id,
        command=cmd,
        snapshot_bytes=tar_bytes,
        snapshot_sha256=snap_sha,
        vorgang=args.vorgang or "",
        note=note,
        inputs=list(args.input or []),
        excluded_files=excluded,
        client_info={
            "hostname": platform.node(),
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
    )

    resp = _submit_via_transport(cfg, req)

    if resp.get("stdout"):
        sys.stdout.write(resp["stdout"])
        sys.stdout.flush()
    if resp.get("stderr"):
        sys.stderr.write(resp["stderr"])
        sys.stderr.flush()

    status = resp.get("status", "unknown")
    run_id = resp.get("run_id") or ""
    tag = resp.get("tag") or ""
    if status == "cap_reached":
        print(f"[jr] {resp.get('message', 'Verwaltungsgrenze reached.')}", file=sys.stderr)
        return 42
    if run_id:
        print(
            f"[jr] run_id={run_id} tag={tag} status={status} exit_code={resp.get('exit_code')}",
            file=sys.stderr,
        )
    elif not resp.get("ok"):
        print(f"[jr] ERROR ({status}): {resp.get('message', '')}", file=sys.stderr)

    if not args.no_fetch and cfg.registratur_fetch_url and (project_dir / ".git").exists():
        try:
            fetch_readonly(project_dir, cfg.registratur_fetch_url, branch=f"akte/{akte_id}")
        except ImmediatError as exc:
            print(f"[jr] warning: read-only fetch failed: {exc}", file=sys.stderr)

    return int(resp.get("exit_code", 1 if not resp.get("ok") else 0))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jr",
        description="Immediatkommission v3.0 Node 1 thin client (submits runs to Node 2 jr-submit).",
    )
    parser.add_argument("--config", help="Path to client.toml (default: IK_CLIENT_CONFIG or ./client.toml)")
    parser.add_argument("--project", default=".", help="Project workspace directory (default: .)")
    parser.add_argument("--akte", help="Akte ID YYYY-NNN (default: IK_AKTE or current akte/* branch)")
    parser.add_argument("-t", "--vorgang", default="", help="Optional free-text Vorgang tag")
    parser.add_argument("-m", "--message", default=None, help="Optional run note (defaults to command)")
    parser.add_argument(
        "--input",
        action="append",
        default=[],
        help="Declare prior run output input (runs/<run-id>/outputs[/subpath])",
    )
    parser.add_argument(
        "--strict-guard",
        action="store_true",
        help="Refuse submission instead of hash-manifesting binary/oversized files",
    )
    parser.add_argument(
        "--no-fetch",
        action="store_true",
        help="Skip post-run read-only git fetch from Registratur",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute after '--'")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        if raw and raw[0] == "fetch":
            fparser = argparse.ArgumentParser(
                prog="jr fetch",
                description="Perform read-only fetch from the Registratur mirror.",
            )
            fparser.add_argument("--config", help="Path to client.toml")
            fparser.add_argument("--project", default=".", help="Project workspace directory")
            fparser.add_argument("--akte", help="Optional Akte ID YYYY-NNN")
            fargs = fparser.parse_args(raw[1:])
            return _cmd_fetch(fargs)

        parser = build_parser()
        args = parser.parse_args(raw)
        return _cmd_submit(args)
    except ImmediatError as exc:
        print(f"[jr] {exc.message}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
