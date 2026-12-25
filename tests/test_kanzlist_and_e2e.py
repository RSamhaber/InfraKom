"""End-to-end Pilot v1 tests for Kanzlist gates: Confirmatory, Exploratory, Pre/Post-Placet ZDA & negative cases."""

from __future__ import annotations

import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from immediatkommission.clerk import main as clerk_main
from immediatkommission.denominator import scan_akte_history
from immediatkommission.errors import GateError, SignatureError
from immediatkommission.git_ops import clone_branch, commit_all, create_tag, push_refs
from immediatkommission.kanzlist import package_akte
from immediatkommission.registrator import main as registrator_main
from immediatkommission.signatures import sign_commit_args, sign_tag_args
from conftest import PilotEnv, standard_code_files


def _drive_to_placet(
    env: PilotEnv,
    tmp_path: Path,
    *,
    akte_id: str = "2026-001",
    slug: str = "pilot_test",
    confirmatory: bool = True,
    pflichtlaeufe: dict[str, str] | None = None,
) -> tuple[str, str]:
    akte_dir = f"{akte_id}_{slug}"
    reskript = env.write_reskript(
        akte_id=akte_id,
        slug=slug,
        confirmatory=confirmatory,
        pflichtlaeufe=pflichtlaeufe or {},
    )
    env.init_akte(reskript, standard_code_files(), akte_id=akte_id)

    assert env.run_jr(["python", "code/run_main.py"], akte_id=akte_id, vorgang="main") == 0
    assert env.run_jr(["python", "code/run_control.py"], akte_id=akte_id, vorgang="ctrl") == 0
    h = scan_akte_history(
        env.registratur_path,
        akte_id,
        f"refs/heads/akte/{akte_id}",
        env.allowed_signers_path,
        verify_signatures=False,
    )
    primary_id, ctrl_id = h.runs[0]["run_id"], h.runs[1]["run_id"]
    extrakt = env.node1_dir / "akten" / akte_dir / "03_konzept" / "extrakt.md"
    extrakt.write_text(
        f"# Extrakt\n\nPrimary `runs/{primary_id}`. Control `runs/{ctrl_id}`.\n",
        encoding="utf-8",
    )
    if pflichtlaeufe:
        for label, cmd_str in pflichtlaeufe.items():
            assert env.run_jr(cmd_str.split(), akte_id=akte_id, vorgang=label) == 0
    else:
        assert env.run_jr(["python", "code/run_null.py"], akte_id=akte_id, vorgang="sync") == 0

    assert (
        registrator_main(
            [
                "--config",
                str(env.spine_toml),
                "vorlage",
                "--akte",
                akte_id,
                "--primary",
                primary_id,
                "--control",
                ctrl_id,
                "--signing-key",
                str(env.minister_key),
            ]
        )
        == 0
    )
    bundle = tmp_path / f"bundle_{akte_id}.md"
    assert (
        clerk_main(
            ["--config", str(env.spine_toml), "bundle", "--akte", akte_id, "--out", str(bundle)]
        )
        == 0
    )
    votum = tmp_path / f"votum_{akte_id}.md"
    votum.write_text("# Votum\n\nPlacet.\n", encoding="utf-8")
    assert (
        clerk_main(
            [
                "--config",
                str(env.spine_toml),
                "file-votum",
                "--akte",
                akte_id,
                "--file",
                str(votum),
                "--verdict",
                "placet",
                "--signing-key",
                str(env.minister_key),
            ]
        )
        == 0
    )
    return akte_dir, primary_id


def _verify_mundum_archive(result: dict) -> None:
    archive = Path(result["archive_path"])
    sums_path = Path(result["sha256sums_path"])
    assert archive.is_file()
    assert sums_path.is_file()
    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        assert members
        assert not any(m.issym() or m.islnk() for m in members)

    for line in sums_path.read_text(encoding="utf-8").splitlines():
        expected_sha, fname = line.split("  ", 1)
        fp = archive.parent / fname
        actual_sha = hashlib.sha256(fp.read_bytes()).hexdigest()
        assert actual_sha == expected_sha


def test_e2e_confirmatory_mundum(pilot_env: PilotEnv, tmp_path: Path) -> None:
    _drive_to_placet(
        pilot_env,
        tmp_path,
        pflichtlaeufe={"null_check": "python code/run_null.py"},
    )
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "entsiegelung",
                "--akte",
                "2026-001",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "signatur",
                "--akte",
                "2026-001",
                "--decision",
                "mundum",
                "--note",
                "Accepted after confirmatory unsealing.",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    res = package_akte(pilot_env.spine_config, "2026-001", out_dir=tmp_path / "mundum_out")
    assert res["stamp"] == "CONFIRMATORY"
    assert res["zero_diff_verified"] is True
    assert res["c_unseal"] is not None
    _verify_mundum_archive(res)


def test_e2e_exploratory_mundum_skips_entsiegelung(pilot_env: PilotEnv, tmp_path: Path) -> None:
    _drive_to_placet(pilot_env, tmp_path, akte_id="2026-002", slug="expl_run", confirmatory=False)
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "signatur",
                "--akte",
                "2026-002",
                "--decision",
                "mundum",
                "--note",
                "Exploratory archive.",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    res = package_akte(pilot_env.spine_config, "2026-002", out_dir=tmp_path / "expl_out")
    assert res["stamp"] == "EXPLORATIV"
    assert res["c_unseal"] is None
    _verify_mundum_archive(res)


def test_e2e_pre_placet_zda_skips_post_placet_checks(pilot_env: PilotEnv, tmp_path: Path) -> None:
    reskript = pilot_env.write_reskript(akte_id="2026-003", slug="killed_early")
    pilot_env.init_akte(reskript, standard_code_files(), akte_id="2026-003")
    assert (
        registrator_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "impasse-ruling",
                "--akte",
                "2026-003",
                "--decision",
                "zda",
                "--note",
                "Closed pre-Placet.",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    res = package_akte(pilot_env.spine_config, "2026-003", out_dir=tmp_path / "zda_pre")
    assert res["stamp"] == "ZDA"
    assert res["pre_placet_zda"] is True
    _verify_mundum_archive(res)


def test_e2e_post_placet_zda_requires_entsiegelung_and_zero_diff(pilot_env: PilotEnv, tmp_path: Path) -> None:
    _drive_to_placet(pilot_env, tmp_path, akte_id="2026-004", slug="neg_result")
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "entsiegelung",
                "--akte",
                "2026-004",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "signatur",
                "--akte",
                "2026-004",
                "--decision",
                "zda",
                "--note",
                "Negative result archived post-Placet.",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    res = package_akte(pilot_env.spine_config, "2026-004", out_dir=tmp_path / "zda_post")
    assert res["stamp"] == "ZDA"
    assert res["pre_placet_zda"] is False
    assert res["zero_diff_verified"] is True
    _verify_mundum_archive(res)


def test_kanzlist_refuses_post_placet_code_edit(pilot_env: PilotEnv, tmp_path: Path) -> None:
    _drive_to_placet(pilot_env, tmp_path, akte_id="2026-005", slug="tamper_code")
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "entsiegelung",
                "--akte",
                "2026-005",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    # Tamper with code/ AFTER Placet and BEFORE Signatur!
    repo = clone_branch(pilot_env.registratur_path, tmp_path / "tamper", branch="akte/2026-005")
    (repo / "code" / "params.yaml").write_text("flux_threshold: 999.0\n", encoding="utf-8")
    commit_all(
        repo,
        "sneaky post-Placet edit",
        author_name=pilot_env.minister_principal,
        author_email=pilot_env.minister_principal,
        signing_args=sign_commit_args(pilot_env.minister_key),
    )
    push_refs(repo, ["refs/heads/akte/2026-005:refs/heads/akte/2026-005"])

    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "signatur",
                "--akte",
                "2026-005",
                "--decision",
                "mundum",
                "--note",
                "Trying to ship tampered code.",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    with pytest.raises(GateError, match="Post-Placet freeze violated"):
        package_akte(pilot_env.spine_config, "2026-005", out_dir=tmp_path / "bad_out")


def test_kanzlist_refuses_missing_entsiegelung_and_rogue_signatur(pilot_env: PilotEnv, tmp_path: Path) -> None:
    # Missing Entsiegelung on confirmatory Akte
    _drive_to_placet(pilot_env, tmp_path, akte_id="2026-006", slug="no_unseal")
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "signatur",
                "--akte",
                "2026-006",
                "--decision",
                "mundum",
                "--note",
                "Forgot Entsiegelung.",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    with pytest.raises(GateError, match="05_entsiegelung.json"):
        package_akte(pilot_env.spine_config, "2026-006", out_dir=tmp_path / "bad_unseal")

    # Rogue-key-signed signatur/<akte> tag refused!
    _drive_to_placet(pilot_env, tmp_path, akte_id="2026-007", slug="rogue_sig", confirmatory=False)
    repo = clone_branch(pilot_env.registratur_path, tmp_path / "rogue", branch="akte/2026-007")
    sig_p = repo / "akten" / "2026-007_rogue_sig" / "05_signatur.md"
    sig_p.write_text("---\ndecision: MUNDUM\n---\nForged.\n", encoding="utf-8")
    c_rogue = commit_all(
        repo,
        "forged signatur",
        author_name="Rogue",
        author_email="rogue@local",
        signing_args=sign_commit_args(pilot_env.rogue_key),
    )
    create_tag(
        repo,
        "signatur/2026-007",
        c_rogue,
        "forged tag",
        author_name="Rogue",
        author_email="rogue@local",
        signing_args=sign_tag_args(pilot_env.rogue_key),
    )
    push_refs(
        repo,
        ["refs/heads/akte/2026-007:refs/heads/akte/2026-007", "refs/tags/signatur/2026-007"],
    )
    with pytest.raises(SignatureError):
        package_akte(pilot_env.spine_config, "2026-007", out_dir=tmp_path / "bad_rogue")


def test_kanzlist_refuses_mismatched_c_vorlage_in_entsiegelung(pilot_env: PilotEnv, tmp_path: Path) -> None:
    _drive_to_placet(pilot_env, tmp_path, akte_id="2026-008", slug="bad_ref")
    repo = clone_branch(pilot_env.registratur_path, tmp_path / "badref", branch="akte/2026-008")
    unseal_p = repo / "akten" / "2026-008_bad_ref" / "05_entsiegelung.json"
    unseal_p.write_text(
        json.dumps({"c_vorlage": "0" * 40, "exit_code": 0}) + "\n", encoding="utf-8"
    )
    commit_all(
        repo,
        "wrong C_vorlage unseal",
        author_name=pilot_env.minister_principal,
        author_email=pilot_env.minister_principal,
        signing_args=sign_commit_args(pilot_env.minister_key),
    )
    push_refs(repo, ["refs/heads/akte/2026-008:refs/heads/akte/2026-008"])
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "signatur",
                "--akte",
                "2026-008",
                "--decision",
                "mundum",
                "--note",
                "Bad unseal ref.",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    with pytest.raises(GateError, match="references C_vorlage"):
        package_akte(pilot_env.spine_config, "2026-008", out_dir=tmp_path / "bad_ref_out")
