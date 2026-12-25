"""Node 2 Registrator CLI: bare Registratur, custody, Akte init, Nachträge, Impasse & Vorlage."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

from .config import SpineConfig, load_spine_config
from .custody import build_custody_manifest, verify_custody_manifest
from .denominator import (
    check_citations,
    check_pflichtlaeufe,
    resolve_run_ref,
    scan_akte_history,
)
from .errors import GateError, ImmediatError
from .frontmatter import parse_reskript, render_frontmatter
from .git_ops import (
    clone_branch,
    commit_all,
    commit_sha_for_ref,
    create_tag,
    init_bare_registratur,
    list_tags,
    list_tree_files,
    push_refs,
    resolve_akte_dir_in_rev,
    rev_exists,
    rmtree_force,
    run_git,
    show_file,
    tree_sha,
    verify_registratur_protections,
)
from .replay import run_replay
from .signatures import (
    require_valid_commit_signature,
    require_valid_tag_signature,
    sign_commit_args,
    sign_tag_args,
)
from .state import (
    akte_lock,
    get_or_create_akte_state,
    load_state,
    save_state,
    utc_now_iso,
)


def _cmd_init_registratur(args: argparse.Namespace) -> int:
    config = load_spine_config(args.config)
    reg = init_bare_registratur(
        config.registratur_path,
        author_name=config.default_git_author_name,
        author_email=config.default_git_author_email,
    )
    status = verify_registratur_protections(reg)
    print(json.dumps({"registratur_path": str(reg), "protections": status}, indent=2))
    return 0


def _cmd_custody_init(args: argparse.Namespace) -> int:
    if args.vault_dir:
        vault_dir = Path(args.vault_dir).resolve()
    else:
        config = load_spine_config(args.config)
        vault_dir = config.vault_path
    manifest = build_custody_manifest(vault_dir)
    out = Path(args.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "manifest_path": str(out),
                "file_count": manifest["file_count"],
                "manifest_sha256": manifest["manifest_sha256"],
            },
            indent=2,
        )
    )
    return 0


def _cmd_custody_verify(args: argparse.Namespace) -> int:
    if args.vault_dir:
        vault_dir = Path(args.vault_dir).resolve()
    else:
        config = load_spine_config(args.config)
        vault_dir = config.vault_path
    manifest_path = Path(args.manifest).resolve()
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GateError(f"Cannot read custody manifest {manifest_path}: {exc}") from exc
    report = verify_custody_manifest(vault_dir, manifest, strict=True)
    print(json.dumps(report.to_dict(), indent=2))
    return 0


def _cmd_akte_init(args: argparse.Namespace) -> int:
    config = load_spine_config(args.config)
    signing_key = Path(args.signing_key).resolve()
    reskript_path = Path(args.reskript).resolve()
    reskript_text = reskript_path.read_text(encoding="utf-8")
    spec, _ = parse_reskript(reskript_text)

    if args.akte and args.akte != spec.akte_id:
        raise GateError(
            f"--akte {args.akte} does not match 01_reskript.md akte_id {spec.akte_id}"
        )
    akte_id = spec.akte_id
    akte_dir = f"{spec.akte_id}_{spec.slug}"
    branch_name = f"akte/{akte_id}"
    branch_ref = f"refs/heads/{branch_name}"
    reskript_tag = f"reskript/{akte_id}"

    if args.custody_manifest:
        custody_manifest = json.loads(Path(args.custody_manifest).read_text(encoding="utf-8"))
    else:
        custody_manifest = build_custody_manifest(config.vault_path)
    verify_custody_manifest(config.vault_path, custody_manifest, strict=True)

    with akte_lock(config.state_dir, akte_id):
        if rev_exists(config.registratur_path, branch_ref):
            raise GateError(f"Akte branch already exists on Registratur: {branch_name}")
        if rev_exists(config.registratur_path, f"refs/tags/{reskript_tag}"):
            raise GateError(f"Reskript tag already exists: {reskript_tag}")

        config.work_root.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="ik_init_", dir=str(config.work_root)))
        try:
            repo = clone_branch(config.registratur_path, tmp / "repo", branch="main")
            run_git(["checkout", "-b", branch_name], cwd=repo)

            akte_root = repo / "akten" / akte_dir
            (akte_root / "03_konzept").mkdir(parents=True, exist_ok=True)
            (akte_root / "04_voten").mkdir(parents=True, exist_ok=True)
            (akte_root / "01_reskript.md").write_text(reskript_text, encoding="utf-8")
            (akte_root / "03_konzept" / ".gitkeep").write_text("", encoding="utf-8")
            (akte_root / "04_voten" / ".gitkeep").write_text("", encoding="utf-8")

            (repo / "custody_manifest.json").write_text(
                json.dumps(custody_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            code_target = repo / "code"
            if args.code_dir:
                src_code = Path(args.code_dir).resolve()
                if not src_code.is_dir():
                    raise GateError(f"--code-dir does not exist: {src_code}")
                shutil.copytree(src_code, code_target, dirs_exist_ok=True)
            else:
                code_target.mkdir(parents=True, exist_ok=True)
                (code_target / ".gitkeep").write_text("", encoding="utf-8")

            c_init = commit_all(
                repo,
                f"Initialize Akte {akte_dir} (General-Reskript)\n\nIK-Kind: reskript\nIK-Akte: {akte_id}",
                author_name=config.minister_principal,
                author_email=config.minister_principal,
                signing_args=sign_commit_args(signing_key),
            )
            create_tag(
                repo,
                reskript_tag,
                c_init,
                f"General-Reskript for Akte {akte_dir}",
                author_name=config.minister_principal,
                author_email=config.minister_principal,
                signing_args=sign_tag_args(signing_key),
            )
            require_valid_commit_signature(repo, c_init, config.allowed_signers_path)
            require_valid_tag_signature(repo, reskript_tag, config.allowed_signers_path)

            push_refs(
                repo,
                [
                    f"{branch_ref}:{branch_ref}",
                    f"refs/tags/{reskript_tag}:refs/tags/{reskript_tag}",
                ],
            )
        finally:
            rmtree_force(tmp)

        state = load_state(config.state_dir)
        entry = get_or_create_akte_state(
            state, akte_id, akte_dir=akte_dir, confirmatory=spec.confirmatory
        )
        entry["state"] = "BEARBEITUNG"
        entry["updated_at"] = utc_now_iso()
        save_state(config.state_dir, state)

    print(
        json.dumps(
            {
                "akte_id": akte_id,
                "akte_dir": akte_dir,
                "branch": branch_name,
                "reskript_tag": reskript_tag,
                "reskript_commit": c_init,
                "custody_manifest_sha256": custody_manifest["manifest_sha256"],
            },
            indent=2,
        )
    )
    return 0


def _apply_nachtrag_to_reskript(
    current_text: str,
    note: str,
    drop_pflicht: list[str],
    set_pflicht: list[str],
    replacement_text: str | None = None,
) -> tuple[str, Any]:
    if replacement_text is not None:
        new_text = replacement_text
        if note.strip():
            new_text = new_text.rstrip() + f"\n\n### Nachtrag ({utc_now_iso()})\n{note.strip()}\n"
        spec, _ = parse_reskript(new_text)
        return new_text, spec

    spec, body = parse_reskript(current_text)
    data = dict(spec.raw)
    pflicht = dict(spec.pflichtlaeufe)
    for label in drop_pflicht:
        pflicht.pop(label, None)
    for pair in set_pflicht:
        if "=" not in pair:
            raise GateError(f"--set-pflichtlauf expects NAME=COMMAND, got {pair!r}")
        k, v = pair.split("=", 1)
        pflicht[k.strip()] = v.strip()
    data["pflichtlaeufe"] = pflicht
    new_body = body.rstrip() + f"\n\n### Nachtrag ({utc_now_iso()})\n{note.strip()}\n"
    new_text = render_frontmatter(data) + "\n" + new_body.lstrip("\n")
    new_spec, _ = parse_reskript(new_text)
    return new_text, new_spec


def _cmd_nachtrag(args: argparse.Namespace) -> int:
    config = load_spine_config(args.config)
    akte_id = args.akte
    signing_key = Path(args.signing_key).resolve()
    branch_name = f"akte/{akte_id}"
    branch_ref = f"refs/heads/{branch_name}"

    with akte_lock(config.state_dir, akte_id):
        akte_dir = resolve_akte_dir_in_rev(config.registratur_path, branch_ref, akte_id)
        replacement = (
            Path(args.reskript_file).read_text(encoding="utf-8")
            if args.reskript_file
            else None
        )
        config.work_root.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="ik_nachtrag_", dir=str(config.work_root)))
        try:
            repo = clone_branch(config.registratur_path, tmp / "repo", branch=branch_name)
            reskript_file = repo / "akten" / akte_dir / "01_reskript.md"
            current = reskript_file.read_text(encoding="utf-8")
            updated, new_spec = _apply_nachtrag_to_reskript(
                current,
                args.note,
                list(args.drop_pflichtlauf or []),
                list(args.set_pflichtlauf or []),
                replacement_text=replacement,
            )
            reskript_file.write_text(updated, encoding="utf-8")
            c_nach = commit_all(
                repo,
                f"Nachtrag {akte_id}: {args.note}\n\nIK-Kind: nachtrag\nIK-Akte: {akte_id}",
                author_name=config.minister_principal,
                author_email=config.minister_principal,
                signing_args=sign_commit_args(signing_key),
                stage_paths=[f"akten/{akte_dir}/01_reskript.md"],
            )
            require_valid_commit_signature(repo, c_nach, config.allowed_signers_path)
            push_refs(repo, [f"{branch_ref}:{branch_ref}"])
        finally:
            rmtree_force(tmp)

    print(
        json.dumps(
            {
                "akte_id": akte_id,
                "commit": c_nach,
                "pflichtlaeufe": new_spec.pflichtlaeufe,
            },
            indent=2,
        )
    )
    return 0


def _cmd_impasse_ruling(args: argparse.Namespace) -> int:
    config = load_spine_config(args.config)
    akte_id = args.akte
    decision = args.decision.lower()
    signing_key = Path(args.signing_key).resolve()
    branch_name = f"akte/{akte_id}"
    branch_ref = f"refs/heads/{branch_name}"

    with akte_lock(config.state_dir, akte_id):
        akte_dir = resolve_akte_dir_in_rev(config.registratur_path, branch_ref, akte_id)
        existing_impasse_tags = list_tags(config.registratur_path, f"impasse/{akte_id}/*")
        next_k = len(existing_impasse_tags) + 1
        impasse_tag = f"impasse/{akte_id}/{next_k:03d}"

        config.work_root.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="ik_impasse_", dir=str(config.work_root)))
        try:
            repo = clone_branch(config.registratur_path, tmp / "repo", branch=branch_name)
            reskript_file = repo / "akten" / akte_dir / "01_reskript.md"
            stage_paths: list[str] = []

            if args.nachtrag_file:
                new_text = Path(args.nachtrag_file).read_text(encoding="utf-8")
                parse_reskript(new_text)
                reskript_file.write_text(new_text, encoding="utf-8")
                stage_paths.append(f"akten/{akte_dir}/01_reskript.md")
            elif decision == "resume":
                current = reskript_file.read_text(encoding="utf-8")
                updated, _ = _apply_nachtrag_to_reskript(
                    current,
                    f"IMPASSE ruling ({impasse_tag}, decision=resume): {args.note}",
                    [],
                    [],
                )
                reskript_file.write_text(updated, encoding="utf-8")
                stage_paths.append(f"akten/{akte_dir}/01_reskript.md")

            ruling_file = repo / "akten" / akte_dir / "04_voten" / f"impasse_{next_k:03d}.md"
            ruling_file.parent.mkdir(parents=True, exist_ok=True)
            ruling_file.write_text(
                f"# Impasse Ruling {impasse_tag}\n\n"
                f"- **Decision:** `{decision}`\n"
                f"- **Recorded:** `{utc_now_iso()}`\n\n"
                f"{args.note.strip()}\n",
                encoding="utf-8",
            )
            stage_paths.append(f"akten/{akte_dir}/04_voten/impasse_{next_k:03d}.md")

            c_ruling = commit_all(
                repo,
                f"IMPASSE ruling {impasse_tag} ({decision}): {args.note}\n\n"
                f"IK-Kind: impasse-ruling\nIK-Akte: {akte_id}\nIK-Decision: {decision}",
                author_name=config.minister_principal,
                author_email=config.minister_principal,
                signing_args=sign_commit_args(signing_key),
                stage_paths=stage_paths,
            )
            create_tag(
                repo,
                impasse_tag,
                c_ruling,
                f"IMPASSE ruling ({decision})",
                author_name=config.minister_principal,
                author_email=config.minister_principal,
                signing_args=sign_tag_args(signing_key),
            )
            require_valid_commit_signature(repo, c_ruling, config.allowed_signers_path)
            require_valid_tag_signature(repo, impasse_tag, config.allowed_signers_path)

            refs_to_push = [
                f"{branch_ref}:{branch_ref}",
                f"refs/tags/{impasse_tag}:refs/tags/{impasse_tag}",
            ]

            c_final = None
            signatur_tag = None
            if decision == "zda":
                sig_path = repo / "akten" / akte_dir / "05_signatur.md"
                sig_fm = render_frontmatter(
                    {
                        "akte_id": akte_id,
                        "decision": "ZDA",
                        "pre_placet": True,
                        "recorded_at": utc_now_iso(),
                        "impasse_tag": impasse_tag,
                    }
                )
                sig_path.write_text(
                    sig_fm + "\n" + args.note.strip() + "\n",
                    encoding="utf-8",
                )
                c_final = commit_all(
                    repo,
                    f"Signatur ZDA (pre-Placet) {akte_id}\n\nIK-Kind: signatur\nIK-Akte: {akte_id}\nIK-Decision: ZDA",
                    author_name=config.minister_principal,
                    author_email=config.minister_principal,
                    signing_args=sign_commit_args(signing_key),
                    stage_paths=[f"akten/{akte_dir}/05_signatur.md"],
                )
                signatur_tag = f"signatur/{akte_id}"
                create_tag(
                    repo,
                    signatur_tag,
                    c_final,
                    f"Pre-Placet ZDA signatur for {akte_id}",
                    author_name=config.minister_principal,
                    author_email=config.minister_principal,
                    signing_args=sign_tag_args(signing_key),
                )
                require_valid_commit_signature(repo, c_final, config.allowed_signers_path)
                require_valid_tag_signature(repo, signatur_tag, config.allowed_signers_path)
                refs_to_push.append(f"refs/tags/{signatur_tag}:refs/tags/{signatur_tag}")

            push_refs(repo, refs_to_push)
        finally:
            rmtree_force(tmp)

        state = load_state(config.state_dir)
        entry = get_or_create_akte_state(state, akte_id, akte_dir=akte_dir)
        entry["last_impasse_tag"] = impasse_tag
        if decision == "resume":
            entry["strikes"] = 0
            entry["state"] = "BEARBEITUNG"
        else:
            entry["state"] = "SIGNATUR"
        entry["updated_at"] = utc_now_iso()
        save_state(config.state_dir, state)

    print(
        json.dumps(
            {
                "akte_id": akte_id,
                "decision": decision,
                "impasse_tag": impasse_tag,
                "ruling_commit": c_ruling,
                "signatur_tag": signatur_tag,
                "c_final": c_final,
                "strikes_reset": decision == "resume",
            },
            indent=2,
        )
    )
    return 0


def _cmd_vorlage(args: argparse.Namespace) -> int:
    config = load_spine_config(args.config)
    akte_id = args.akte
    branch_name = f"akte/{akte_id}"
    branch_ref = f"refs/heads/{branch_name}"
    reskript_tag = f"reskript/{akte_id}"

    with akte_lock(config.state_dir, akte_id):
        if not rev_exists(config.registratur_path, branch_ref):
            raise GateError(f"Akte branch does not exist: {branch_name}")
        require_valid_tag_signature(
            config.registratur_path, reskript_tag, config.allowed_signers_path
        )
        if rev_exists(config.registratur_path, f"refs/tags/signatur/{akte_id}"):
            raise GateError(f"Akte {akte_id} is already finalized")

        state = load_state(config.state_dir)
        mode = state.get("mode", "calibration")
        signing_key = Path(args.signing_key).resolve() if args.signing_key else None
        if mode == "calibration" and signing_key is None:
            raise GateError(
                "Calibration mode requires Minister --signing-key to SSH-sign the Vorlage tag."
            )

        candidate_ref = args.candidate or branch_ref
        c_candidate = commit_sha_for_ref(config.registratur_path, candidate_ref)
        akte_dir = resolve_akte_dir_in_rev(config.registratur_path, c_candidate, akte_id)

        reskript_md = show_file(
            config.registratur_path, c_candidate, f"akten/{akte_dir}/01_reskript.md"
        )
        if not reskript_md:
            raise GateError(f"Missing 01_reskript.md at {c_candidate}")
        reskript_spec, _ = parse_reskript(reskript_md)

        akte_entry = get_or_create_akte_state(
            state, akte_id, akte_dir=akte_dir, confirmatory=reskript_spec.confirmatory
        )
        if akte_entry.get("state") == "IMPASSE":
            raise GateError(
                f"Akte {akte_id} is in IMPASSE; resolve with a signed impasse-ruling before Vorlage."
            )

        # 1. Custody verification against Node 2 vault.
        custody_text = show_file(config.registratur_path, c_candidate, "custody_manifest.json")
        if not custody_text:
            raise GateError("Missing custody_manifest.json")
        custody_manifest = json.loads(custody_text)
        custody_report = verify_custody_manifest(config.vault_path, custody_manifest, strict=True)

        # 2. Whole-Akte denominator from Registratur.
        history = scan_akte_history(
            config.registratur_path, akte_id, c_candidate, config.allowed_signers_path
        )

        # 3. Validate promoted primary + control runs.
        primary = resolve_run_ref(history, args.primary)
        if primary is None:
            raise GateError(f"Primary run {args.primary!r} not found in Akte {akte_id} history")
        if primary["status"] != "closed" or primary.get("exit_code") != 0:
            raise GateError(
                f"Primary run {primary['run_id']} must be closed with exit_code=0 "
                f"(status={primary['status']}, exit_code={primary.get('exit_code')})"
            )
        candidate_code_tree = tree_sha(config.registratur_path, c_candidate, "code") or ""
        if primary.get("code_tree_sha") != candidate_code_tree:
            raise GateError(
                f"Primary run {primary['run_id']} code_tree_sha ({primary.get('code_tree_sha')}) "
                f"does not match candidate code/ tree ({candidate_code_tree})"
            )

        control_runs: list[dict[str, Any]] = []
        seen_ctrl: set[str] = {primary["run_id"]}
        for ctrl_ref in args.control or []:
            ctrl = resolve_run_ref(history, ctrl_ref)
            if ctrl is None:
                raise GateError(f"Control run {ctrl_ref!r} not found in Akte {akte_id} history")
            if ctrl["status"] != "closed" or ctrl.get("exit_code") != 0:
                raise GateError(
                    f"Control run {ctrl['run_id']} must be closed with exit_code=0"
                )
            if ctrl["run_id"] not in seen_ctrl:
                seen_ctrl.add(ctrl["run_id"])
                control_runs.append(ctrl)

        # 4. Pflichtläufe gate (matching candidate code/ tree & exit 0).
        pflicht_report = check_pflichtlaeufe(
            history, candidate_code_tree, reskript_spec.pflichtlaeufe
        )
        if not pflicht_report.ok:
            raise GateError(
                f"Vorlage refused: unsatisfied Pflichtlauf/Pflichtläufe for code tree "
                f"{candidate_code_tree[:12]}: {pflicht_report.missing}"
            )

        # 5. Orphan & primary citation check on 03_konzept/.
        konzept_prefix = f"akten/{akte_dir}/03_konzept/"
        konzept_files: dict[str, str] = {}
        for rel in list_tree_files(config.registratur_path, c_candidate, konzept_prefix):
            if rel.endswith(".gitkeep"):
                continue
            content = show_file(config.registratur_path, c_candidate, rel)
            if content is not None:
                konzept_files[rel] = content
        citation_report = check_citations(konzept_files, history, primary["run_id"])
        if not citation_report.ok:
            raise GateError("Vorlage refused (citation check): " + "; ".join(citation_report.errors))

        # 6. Node 2 clean-clone Replay.
        replay_report = run_replay(
            config,
            akte_id,
            akte_dir,
            c_candidate,
            reskript_spec,
            primary,
            control_runs,
            history,
        )
        if not replay_report["passed"]:
            raise GateError(
                f"Vorlage refused: Node 2 Replay ({replay_report['mode']}) failed: "
                + json.dumps(replay_report["runs"])
            )

        # 7. Mint 00_praesentatum.json (NO audit/vorlage/strike counts!) & reference-only 02_eingang.json.
        existing_vtags = list_tags(config.registratur_path, f"vorlage/{akte_id}/*")
        next_v = len(existing_vtags) + 1
        vorlage_tag = f"vorlage/{akte_id}/{next_v:03d}"

        praesentatum = {
            "schema_version": 1,
            "akte_id": akte_id,
            "akte_dir": akte_dir,
            "confirmatory": reskript_spec.confirmatory,
            "vorlage_tag": vorlage_tag,
            "candidate_commit": c_candidate,
            "code_tree_sha": candidate_code_tree,
            "generated_at": utc_now_iso(),
            "denominator": history.denominator,
            "all_runs": history.all_runs_table,
            "pflichtlaeufe": pflicht_report.results,
            "citations": {
                "cited_run_ids": citation_report.cited_run_ids,
                "orphan_citations": citation_report.orphan_citations,
                "primary_cited": citation_report.primary_cited,
            },
            "custody": custody_report.to_dict(),
            "replay": replay_report,
        }

        eingang = {
            "schema_version": 1,
            "akte_id": akte_id,
            "vorlage_tag": vorlage_tag,
            "candidate_commit": c_candidate,
            "code_tree_sha": candidate_code_tree,
            "custody_manifest_sha256": custody_report.manifest_sha256,
            "primary_run": {
                "run_id": primary["run_id"],
                "tag": primary["tag"],
                "c_pre": primary["c_pre"],
                "c_post": primary["c_post"],
                "code_tree_sha": primary["code_tree_sha"],
            },
            "control_runs": [
                {
                    "run_id": cr["run_id"],
                    "tag": cr["tag"],
                    "c_pre": cr["c_pre"],
                    "c_post": cr["c_post"],
                    "code_tree_sha": cr["code_tree_sha"],
                }
                for cr in control_runs
            ],
            "pflichtlauf_runs": [
                {"label": item["label"], "run_id": item["run_id"], "tag": item["tag"]}
                for item in pflicht_report.results
            ],
        }

        config.work_root.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="ik_vorlage_", dir=str(config.work_root)))
        try:
            repo = clone_branch(config.registratur_path, tmp / "repo", branch=branch_name)
            akte_root = repo / "akten" / akte_dir
            (akte_root / "00_praesentatum.json").write_text(
                json.dumps(praesentatum, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            (akte_root / "02_eingang.json").write_text(
                json.dumps(eingang, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )

            author = config.minister_principal if signing_key else config.default_git_author_name
            email = config.minister_principal if signing_key else config.default_git_author_email
            c_vorlage = commit_all(
                repo,
                f"Vorlage {vorlage_tag} (primary={primary['run_id']})\n\n"
                f"IK-Kind: vorlage\nIK-Akte: {akte_id}\nIK-Vorlage: {vorlage_tag}",
                author_name=author,
                author_email=email,
                signing_args=sign_commit_args(signing_key) if signing_key else None,
                stage_paths=[
                    f"akten/{akte_dir}/00_praesentatum.json",
                    f"akten/{akte_dir}/02_eingang.json",
                ],
            )
            create_tag(
                repo,
                vorlage_tag,
                c_vorlage,
                f"Vorlage {vorlage_tag} (primary={primary['run_id']})",
                author_name=author,
                author_email=email,
                signing_args=sign_tag_args(signing_key) if signing_key else None,
            )
            if mode == "calibration":
                require_valid_tag_signature(repo, vorlage_tag, config.allowed_signers_path)

            push_refs(
                repo,
                [
                    f"{branch_ref}:{branch_ref}",
                    f"refs/tags/{vorlage_tag}:refs/tags/{vorlage_tag}",
                ],
            )
        finally:
            rmtree_force(tmp)

        akte_entry["state"] = "VORLAGE"
        akte_entry["vorlagen_count"] = int(akte_entry.get("vorlagen_count", 0)) + 1
        akte_entry["active_vorlage"] = vorlage_tag
        akte_entry["active_c_vorlage"] = c_vorlage
        akte_entry["updated_at"] = utc_now_iso()
        save_state(config.state_dir, state)

    print(
        json.dumps(
            {
                "akte_id": akte_id,
                "vorlage_tag": vorlage_tag,
                "c_vorlage": c_vorlage,
                "candidate_commit": c_candidate,
                "primary_run_id": primary["run_id"],
                "control_run_ids": [cr["run_id"] for cr in control_runs],
                "replay_status": replay_report["status"],
                "total_runs_denominator": history.denominator["total_runs"],
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="registrator",
        description="Immediatkommission v3.0 Node 2 Registrator CLI.",
    )
    parser.add_argument("--config", help="Path to Node 2 spine.toml")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-registratur", help="Initialize bare append-only Registratur")
    p_init.set_defaults(func=_cmd_init_registratur)

    p_ci = sub.add_parser("custody-init", help="Build custody_manifest.json for a vault dir")
    p_ci.add_argument("--vault-dir", help="Override vault directory path")
    p_ci.add_argument("--out", required=True, help="Output path for custody_manifest.json")
    p_ci.set_defaults(func=_cmd_custody_init)

    p_cv = sub.add_parser("custody-verify", help="Verify vault dir against custody_manifest.json")
    p_cv.add_argument("--vault-dir", help="Override vault directory path")
    p_cv.add_argument("--manifest", required=True, help="Path to custody_manifest.json")
    p_cv.set_defaults(func=_cmd_custody_verify)

    p_ai = sub.add_parser("akte-init", help="Create an Akte branch with SSH-signed Reskript")
    p_ai.add_argument("--akte", help="Optional Akte ID check (must match front matter)")
    p_ai.add_argument("--reskript", required=True, help="Path to 01_reskript.md")
    p_ai.add_argument("--custody-manifest", help="Optional pre-built custody_manifest.json")
    p_ai.add_argument("--code-dir", help="Optional initial code/ directory to seed")
    p_ai.add_argument("--signing-key", required=True, help="Minister SSH private key path")
    p_ai.set_defaults(func=_cmd_akte_init)

    p_na = sub.add_parser("nachtrag", help="Append an SSH-signed Nachtrag to 01_reskript.md")
    p_na.add_argument("--akte", required=True, help="Akte ID YYYY-NNN")
    p_na.add_argument("--note", required=True, help="Technical mandate update note")
    p_na.add_argument("--drop-pflichtlauf", action="append", default=[], help="Remove a Pflichtlauf label")
    p_na.add_argument("--set-pflichtlauf", action="append", default=[], help="Add/update NAME=COMMAND")
    p_na.add_argument("--reskript-file", help="Replace 01_reskript.md with this file")
    p_na.add_argument("--signing-key", required=True, help="Minister SSH private key path")
    p_na.set_defaults(func=_cmd_nachtrag)

    p_ir = sub.add_parser("impasse-ruling", help="Record SSH-signed Minister ruling at IMPASSE")
    p_ir.add_argument("--akte", required=True, help="Akte ID YYYY-NNN")
    p_ir.add_argument("--decision", choices=["resume", "zda"], required=True)
    p_ir.add_argument("--note", required=True, help="Minister ruling text")
    p_ir.add_argument("--nachtrag-file", help="Optional replacement 01_reskript.md")
    p_ir.add_argument("--signing-key", required=True, help="Minister SSH private key path")
    p_ir.set_defaults(func=_cmd_impasse_ruling)

    p_vo = sub.add_parser("vorlage", help="Verify gates, run Node 2 replay, and mint Vorlage")
    p_vo.add_argument("--akte", required=True, help="Akte ID YYYY-NNN")
    p_vo.add_argument("--primary", required=True, help="Primary run ID or jr tag")
    p_vo.add_argument("--control", action="append", default=[], help="Supporting/control run ID or tag")
    p_vo.add_argument("--candidate", help="Candidate commit/ref (default: akte/<id> HEAD)")
    p_vo.add_argument("--signing-key", help="Minister SSH key (required in calibration mode)")
    p_vo.set_defaults(func=_cmd_vorlage)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ImmediatError as exc:
        print(f"[registrator] {exc.message}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
