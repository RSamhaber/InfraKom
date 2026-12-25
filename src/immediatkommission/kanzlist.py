"""Node 2 Kanzlist CLI: Signatur-gated Mundum / z.d.A. archival packager."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .config import SpineConfig, load_spine_config
from .errors import GateError, ImmediatError
from .frontmatter import parse_reskript, parse_signatur
from .git_ops import (
    archive_tag,
    commit_sha_for_ref,
    diff_paths,
    is_ancestor,
    list_tags,
    resolve_akte_dir_in_rev,
    rev_exists,
    rev_list_commits,
    show_file,
    verify_registratur_protections,
)
from .guard import sha256_file
from .signatures import require_valid_commit_signature, require_valid_tag_signature
from .state import akte_lock, get_or_create_akte_state, load_state, save_state, utc_now_iso


def _find_entsiegelung_commit(
    config: SpineConfig,
    akte_dir: str,
    c_vorlage: str,
    c_final: str,
) -> str | None:
    rel_unseal = f"akten/{akte_dir}/05_entsiegelung.json"
    commits = rev_list_commits(config.registratur_path, f"{c_vorlage}..{c_final}")
    found: str | None = None
    for csha in commits:
        if show_file(config.registratur_path, csha, rel_unseal) is not None:
            found = csha
    return found


def package_akte(
    config: SpineConfig,
    akte_id: str,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    signatur_tag = f"signatur/{akte_id}"
    branch_ref = f"refs/heads/akte/{akte_id}"

    with akte_lock(config.state_dir, akte_id):
        if not rev_exists(config.registratur_path, f"refs/tags/{signatur_tag}"):
            raise GateError(f"Missing signatur tag {signatur_tag} on Registratur")

        # 1. Cryptographic verification of signatur/<akte> tag AND C_final commit.
        tag_sig = require_valid_tag_signature(
            config.registratur_path, signatur_tag, config.allowed_signers_path
        )
        c_final = commit_sha_for_ref(config.registratur_path, f"refs/tags/{signatur_tag}")
        commit_sig = require_valid_commit_signature(
            config.registratur_path, c_final, config.allowed_signers_path
        )

        # 2. Parse 05_signatur.md & 01_reskript.md.
        akte_dir = resolve_akte_dir_in_rev(config.registratur_path, c_final, akte_id)
        sig_md = show_file(
            config.registratur_path, c_final, f"akten/{akte_dir}/05_signatur.md"
        )
        if not sig_md:
            raise GateError(f"Missing akten/{akte_dir}/05_signatur.md at {signatur_tag}")
        sig_meta, _ = parse_signatur(sig_md)
        decision = sig_meta["decision"]  # "MUNDUM" | "ZDA"

        reskript_md = show_file(
            config.registratur_path, c_final, f"akten/{akte_dir}/01_reskript.md"
        )
        if not reskript_md:
            raise GateError(f"Missing akten/{akte_dir}/01_reskript.md at {signatur_tag}")
        reskript_spec, _ = parse_reskript(reskript_md)

        state = load_state(config.state_dir)
        entry = get_or_create_akte_state(
            state, akte_id, akte_dir=akte_dir, confirmatory=reskript_spec.confirmatory
        )

        placet_c_vorlage = entry.get("placet_c_vorlage")
        is_pre_placet_zda = (
            decision == "ZDA" and (not placet_c_vorlage or bool(sig_meta.get("pre_placet")))
        )

        frozen_paths = [
            "code/",
            "eingang/",
            f"akten/{akte_dir}/01_reskript.md",
            f"akten/{akte_dir}/02_eingang.json",
            f"akten/{akte_dir}/03_konzept/",
        ]

        c_vorlage_verified: str | None = None
        c_unseal_verified: str | None = None
        zero_diff_verified = False

        if not is_pre_placet_zda:
            # MUNDUM (or post-Placet ZDA): enforce Placet, ancestry, zero-diff, and Entsiegelung.
            if not placet_c_vorlage:
                raise GateError(
                    f"Cannot package {decision} for {akte_id}: no Placet C_vorlage recorded in Clerk state."
                )
            c_vorlage = commit_sha_for_ref(config.registratur_path, placet_c_vorlage)
            if not is_ancestor(config.registratur_path, c_vorlage, c_final):
                raise GateError(
                    f"Ancestry check failed: C_vorlage ({c_vorlage[:12]}) is not an ancestor of C_final ({c_final[:12]})."
                )
            frozen_diff = diff_paths(config.registratur_path, c_vorlage, c_final, frozen_paths)
            if frozen_diff.strip():
                raise GateError(
                    f"Post-Placet freeze violated between C_vorlage ({c_vorlage[:12]}) and C_final ({c_final[:12]}) "
                    f"on frozen paths:\n{frozen_diff[:1500]}"
                )
            zero_diff_verified = True
            c_vorlage_verified = c_vorlage

            if reskript_spec.confirmatory:
                unseal_text = show_file(
                    config.registratur_path,
                    c_final,
                    f"akten/{akte_dir}/05_entsiegelung.json",
                )
                if not unseal_text:
                    raise GateError(
                        f"Confirmatory Akte {akte_id} is missing 05_entsiegelung.json at {signatur_tag}."
                    )
                try:
                    unseal_data = json.loads(unseal_text)
                except json.JSONDecodeError as exc:
                    raise GateError(f"Malformed 05_entsiegelung.json: {exc}") from exc
                if unseal_data.get("c_vorlage") != c_vorlage:
                    raise GateError(
                        f"Entsiegelung record references C_vorlage {unseal_data.get('c_vorlage')!r}, "
                        f"expected {c_vorlage!r}."
                    )
                c_unseal = _find_entsiegelung_commit(config, akte_dir, c_vorlage, c_final)
                if not c_unseal:
                    raise GateError(
                        f"No Entsiegelung commit found between C_vorlage ({c_vorlage[:12]}) and C_final ({c_final[:12]})."
                    )
                require_valid_commit_signature(
                    config.registratur_path, c_unseal, config.allowed_signers_path
                )
                c_unseal_verified = c_unseal

        # 3. Determine stamp & build self-contained git archive + SHA256SUMS.txt.
        if decision == "ZDA":
            stamp = "ZDA"
        elif reskript_spec.confirmatory:
            stamp = "CONFIRMATORY"
        else:
            stamp = "EXPLORATIV"

        dest_dir = (
            out_dir.resolve()
            if out_dir is not None
            else (config.work_root / "mundum" / akte_dir).resolve()
        )
        dest_dir.mkdir(parents=True, exist_ok=True)
        archive_name = f"{akte_dir}_{stamp}.tar.gz"
        archive_path = dest_dir / archive_name
        archive_tag(config.registratur_path, signatur_tag, archive_path, prefix=akte_dir)

        reg_health = verify_registratur_protections(config.registratur_path)
        if not reg_health.get("ok"):
            raise GateError(f"Registratur protection check failed: {reg_health}")

        manifest = {
            "schema_version": 1,
            "akte_id": akte_id,
            "akte_dir": akte_dir,
            "decision": decision,
            "stamp": stamp,
            "pre_placet_zda": is_pre_placet_zda,
            "confirmatory": reskript_spec.confirmatory,
            "signatur_tag": signatur_tag,
            "c_final": c_final,
            "c_vorlage": c_vorlage_verified,
            "c_unseal": c_unseal_verified,
            "zero_diff_verified": zero_diff_verified,
            "tag_signer": tag_sig.principal,
            "commit_signer": commit_sig.principal,
            "archive_file": archive_name,
            "archive_sha256": sha256_file(archive_path),
            "registratur_protections": reg_health,
            "registratur_synced": rev_exists(config.registratur_path, branch_ref),
            "tags_on_registratur": {
                "reskript": list_tags(config.registratur_path, f"reskript/{akte_id}"),
                "vorlage": list_tags(config.registratur_path, f"vorlage/{akte_id}/*"),
                "impasse": list_tags(config.registratur_path, f"impasse/{akte_id}/*"),
                "signatur": list_tags(config.registratur_path, f"signatur/{akte_id}"),
            },
            "packaged_at": utc_now_iso(),
        }
        manifest_path = dest_dir / "mundum_manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        checksums = [
            f"{sha256_file(archive_path)}  {archive_name}",
            f"{sha256_file(manifest_path)}  mundum_manifest.json",
        ]
        sums_path = dest_dir / "SHA256SUMS.txt"
        sums_path.write_text("\n".join(checksums) + "\n", encoding="utf-8")

        # Update Clerk state terminal transition.
        prev_state = entry.get("state")
        entry["state"] = decision  # "MUNDUM" or "ZDA"
        entry["mundum_dir"] = str(dest_dir)
        entry["mundum_stamp"] = stamp
        entry["updated_at"] = utc_now_iso()
        if prev_state not in {"MUNDUM", "ZDA"}:
            state["completed_akten"] = int(state.get("completed_akten", 0)) + 1
        save_state(config.state_dir, state)

        return {
            **manifest,
            "mundum_dir": str(dest_dir),
            "archive_path": str(archive_path),
            "manifest_path": str(manifest_path),
            "sha256sums_path": str(sums_path),
        }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kanzlist",
        description="Immediatkommission v3.0 Node 2 Kanzlist archival packager.",
    )
    parser.add_argument("--config", help="Path to Node 2 spine.toml")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pkg = sub.add_parser("package", help="Verify Signatur & gates and build 06_mundum archive")
    p_pkg.add_argument("--akte", required=True, help="Akte ID YYYY-NNN")
    p_pkg.add_argument("--out-dir", help="Output directory for archive + SHA256SUMS.txt")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_spine_config(args.config)
        out_dir = Path(args.out_dir) if args.out_dir else None
        result = package_akte(config, args.akte, out_dir=out_dir)
        print(json.dumps(result, indent=2))
        return 0
    except ImmediatError as exc:
        print(f"[kanzlist] {exc.message}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
