"""Node 2 forced-command SSH receiver (`jr-submit`) — sole history writer for `jr` runs."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Sequence

from .config import SpineConfig, load_spine_config
from .custody import verify_custody_manifest
from .denominator import check_run_cap, scan_akte_history
from .errors import CapReachedError, GateError, ImmediatError
from .frontmatter import parse_reskript
from .git_ops import (
    clone_branch,
    commit_all,
    create_tag,
    push_refs,
    resolve_akte_dir_in_rev,
    rev_exists,
    rmtree_force,
    show_file,
    tree_sha,
)
from .guard import unpack_validated_snapshot
from .protocol import read_request, write_response
from .runner import (
    cleanup_staging,
    create_runner,
    hydrate_declared_inputs,
    store_run_outputs,
)
from .signatures import require_valid_tag_signature
from .state import akte_lock, get_or_create_akte_state, load_state, utc_now_iso


def process_submission(
    config: SpineConfig,
    in_stream: BinaryIO,
    out_stream: BinaryIO,
) -> int:
    """Process one framed submission over stdin/stdout (sole writer of `jr` history)."""
    try:
        req = read_request(in_stream, max_snapshot_bytes=config.max_snapshot_bytes)
    except ImmediatError as exc:
        write_response(
            out_stream,
            {
                "ok": False,
                "status": "error",
                "exit_code": exc.exit_code,
                "message": exc.message,
            },
        )
        return exc.exit_code

    akte_id = req.akte_id
    branch_name = f"akte/{akte_id}"
    branch_ref = f"refs/heads/{branch_name}"
    reskript_tag = f"reskript/{akte_id}"
    signatur_tag = f"signatur/{akte_id}"

    with akte_lock(config.state_dir, akte_id):
        clone_tmp: Path | None = None
        inputs_tmp: Path | None = None
        staging_root: Path | None = None
        try:
            if not rev_exists(config.registratur_path, branch_ref):
                raise GateError(f"Akte branch does not exist on Registratur: {branch_name}")
            if not rev_exists(config.registratur_path, f"refs/tags/{reskript_tag}"):
                raise GateError(f"Reskript tag missing: {reskript_tag}")
            require_valid_tag_signature(
                config.registratur_path, reskript_tag, config.allowed_signers_path
            )
            if rev_exists(config.registratur_path, f"refs/tags/{signatur_tag}"):
                raise GateError(f"Akte {akte_id} is already finalized ({signatur_tag})")

            akte_dir = resolve_akte_dir_in_rev(config.registratur_path, branch_ref, akte_id)
            reskript_md = show_file(
                config.registratur_path, branch_ref, f"akten/{akte_dir}/01_reskript.md"
            )
            if not reskript_md:
                raise GateError(f"Missing akten/{akte_dir}/01_reskript.md on {branch_name}")
            reskript_spec, _ = parse_reskript(reskript_md)

            custody_text = show_file(config.registratur_path, branch_ref, "custody_manifest.json")
            if not custody_text:
                raise GateError(f"Missing custody_manifest.json on {branch_name}")
            try:
                custody_manifest = json.loads(custody_text)
            except json.JSONDecodeError as exc:
                raise GateError(f"Malformed custody_manifest.json on {branch_name}: {exc}") from exc

            clerk_state = load_state(config.state_dir)
            akte_entry = get_or_create_akte_state(
                clerk_state, akte_id, akte_dir=akte_dir, confirmatory=reskript_spec.confirmatory
            )

            cap = check_run_cap(
                config.registratur_path,
                akte_id,
                reskript_spec,
                config.allowed_signers_path,
                strikes=int(akte_entry.get("strikes", 0)),
                akte_state=str(akte_entry.get("state", "BEARBEITUNG")),
            )
            if not cap.allowed:
                raise CapReachedError(cap.reason)

            custody_report = verify_custody_manifest(
                config.vault_path, custody_manifest, strict=True
            )

            # History snapshot before creating C_pre (for seq numbering & input hydration).
            history = scan_akte_history(
                config.registratur_path,
                akte_id,
                branch_ref,
                config.allowed_signers_path,
                verify_signatures=False,
            )
            seq = history.max_seq + 1
            tag_name = f"jr/{akte_id}/{seq:04d}"

            config.work_root.mkdir(parents=True, exist_ok=True)
            clone_tmp = Path(tempfile.mkdtemp(prefix="ik_submit_", dir=str(config.work_root)))
            repo = clone_branch(config.registratur_path, clone_tmp / "repo", branch=branch_name)

            # Server-side allowlist + size/binary/traversal guard.
            written_files = unpack_validated_snapshot(
                req.snapshot_bytes,
                repo,
                akte_dir,
                size_guard_bytes=config.size_guard_bytes,
                max_snapshot_bytes=config.max_snapshot_bytes,
            )

            # Commit write-ahead snapshot C_pre and push IMMEDIATELY before execution.
            pre_msg_lines = [
                f"jr-pre {akte_id} #{seq:04d}: {req.note or ' '.join(req.command)}",
                "",
                "IK-Kind: jr-pre",
                f"IK-Akte: {akte_id}",
                f"IK-Seq: {seq}",
                f"IK-Vorgang: {req.vorgang}",
                f"IK-Note: {req.note}",
                f"IK-Command-JSON: {json.dumps(req.command, ensure_ascii=False)}",
                f"IK-Snapshot-SHA256: {req.snapshot_sha256}",
            ]
            pre_stage = _stage_existing(
                repo,
                ["code", f"akten/{akte_dir}/03_konzept", "pyproject.toml", "uv.lock", "requirements.txt"],
            )
            c_pre = commit_all(
                repo,
                "\n".join(pre_msg_lines),
                author_name=config.default_git_author_name,
                author_email=config.default_git_author_email,
                signing_args=None,
                allow_empty=True,
                stage_paths=pre_stage,
            )
            run_id = c_pre[:12]
            code_tree_sha = tree_sha(repo, c_pre, "code") or ""
            push_refs(repo, [f"{branch_ref}:{branch_ref}"])

            # Hydrate declared prior run outputs read-only (SHA-256 verified).
            inputs_tmp = Path(tempfile.mkdtemp(prefix="ik_inputs_", dir=str(config.work_root)))
            hydrated_inputs, input_records = hydrate_declared_inputs(
                config.registratur_path,
                akte_id,
                req.inputs,
                history.runs_by_id,
                config.artifact_root(),
                inputs_tmp,
            )

            # Execute inside isolated Node 2 runner (NO Verschlusssache, NO Registratur, NO SSH keys).
            runner = create_runner(config)
            run_res = runner.execute(
                source_repo=repo,
                akte_dir=akte_dir,
                command=req.command,
                hydrated_inputs=hydrated_inputs,
                verschlusssache_dir=None,
            )
            staging_root = run_res.staging_root

            run_dir = repo / "runs" / run_id
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / "stdout.log").write_text(run_res.stdout, encoding="utf-8")
            (run_dir / "stderr.log").write_text(run_res.stderr, encoding="utf-8")
            if run_res.metrics is not None:
                (run_dir / "metrics.json").write_text(
                    json.dumps(run_res.metrics, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )

            git_outputs_dir = run_dir / "outputs"
            artifact_outputs_dir = config.artifact_root() / akte_id / run_id / "outputs"
            output_manifest = store_run_outputs(
                run_res.raw_outputs_dir,
                git_outputs_dir,
                artifact_outputs_dir,
                config.size_guard_bytes,
            )

            meta = {
                "schema_version": 1,
                "run_id": run_id,
                "akte_id": akte_id,
                "seq": seq,
                "tag": tag_name,
                "c_pre": c_pre,
                "code_tree_sha": code_tree_sha,
                "command": req.command,
                "vorgang": req.vorgang,
                "note": req.note,
                "exit_code": run_res.exit_code,
                "duration_s": run_res.duration_s,
                "recorded_at": utc_now_iso(),
                "snapshot_sha256": req.snapshot_sha256,
                "snapshot_files": written_files,
                "excluded_files": req.excluded_files,
                "inputs": input_records,
                "outputs": output_manifest,
                "metrics": run_res.metrics,
                "custody_manifest_sha256": custody_report.manifest_sha256,
                "runner": run_res.runner_info,
                "client": req.client_info,
            }
            (run_dir / "meta.json").write_text(
                json.dumps(meta, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            post_msg_lines = [
                f"jr-post {akte_id} #{seq:04d} [{run_id}] exit={run_res.exit_code}",
                "",
                "IK-Kind: jr-post",
                f"IK-Akte: {akte_id}",
                f"IK-Run-ID: {run_id}",
                f"IK-Seq: {seq}",
                f"IK-Vorgang: {req.vorgang}",
                f"IK-Exit-Code: {run_res.exit_code}",
            ]
            c_post = commit_all(
                repo,
                "\n".join(post_msg_lines),
                author_name=config.default_git_author_name,
                author_email=config.default_git_author_email,
                signing_args=None,
                stage_paths=[f"runs/{run_id}"],
            )
            create_tag(
                repo,
                tag_name,
                c_post,
                f"jr run {run_id} (exit={run_res.exit_code})",
                author_name=config.default_git_author_name,
                author_email=config.default_git_author_email,
                signing_args=None,
            )
            push_refs(repo, [f"{branch_ref}:{branch_ref}", f"refs/tags/{tag_name}:refs/tags/{tag_name}"])

            write_response(
                out_stream,
                {
                    "ok": True,
                    "status": "completed",
                    "exit_code": run_res.exit_code,
                    "run_id": run_id,
                    "seq": seq,
                    "tag": tag_name,
                    "c_pre": c_pre,
                    "c_post": c_post,
                    "code_tree_sha": code_tree_sha,
                    "duration_s": run_res.duration_s,
                    "stdout": run_res.stdout,
                    "stderr": run_res.stderr,
                    "metrics": run_res.metrics,
                    "outputs": output_manifest,
                    "excluded_files": req.excluded_files,
                    "message": "ok",
                },
            )
            return run_res.exit_code

        except CapReachedError as exc:
            write_response(
                out_stream,
                {
                    "ok": False,
                    "status": "cap_reached",
                    "exit_code": 42,
                    "message": exc.message,
                },
            )
            return 42
        except ImmediatError as exc:
            write_response(
                out_stream,
                {
                    "ok": False,
                    "status": "error",
                    "exit_code": exc.exit_code,
                    "message": exc.message,
                },
            )
            return exc.exit_code
        finally:
            if staging_root is not None:
                cleanup_staging(staging_root)
            if inputs_tmp is not None:
                rmtree_force(inputs_tmp)
            if clone_tmp is not None:
                rmtree_force(clone_tmp)


def _stage_existing(repo: Path, candidates: list[str]) -> list[str]:
    return [c for c in candidates if (repo / c).exists()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jr-submit",
        description="Immediatkommission v3.0 Node 2 forced-command SSH receiver.",
    )
    parser.add_argument(
        "--config",
        help="Path to Node 2 spine.toml (default: IK_SPINE_CONFIG or ./spine.toml)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_spine_config(args.config)
    except ImmediatError as exc:
        write_response(
            sys.stdout.buffer,
            {"ok": False, "status": "error", "exit_code": exc.exit_code, "message": exc.message},
        )
        return exc.exit_code
    return process_submission(config, sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
