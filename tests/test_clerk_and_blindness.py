"""Tests for blind Korreferat bundle, params.yaml diff, reminders, strikes & Entsiegelung."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from immediatkommission.clerk import main as clerk_main
from immediatkommission.denominator import scan_akte_history
from immediatkommission.git_ops import show_file
from immediatkommission.registrator import main as registrator_main
from conftest import PilotEnv, standard_code_files


def _prepare_vorlage(env: PilotEnv, *, change_param: bool = False) -> str:
    if change_param:
        (env.node1_dir / "code" / "params.yaml").write_text("flux_threshold: 25.0\n", encoding="utf-8")
    assert env.run_jr(["python", "code/run_main.py"], vorgang="analysis") == 0
    h = scan_akte_history(
        env.registratur_path,
        "2026-001",
        "refs/heads/akte/2026-001",
        env.allowed_signers_path,
        verify_signatures=False,
    )
    rid = h.runs[-1]["run_id"]
    extrakt = env.node1_dir / "akten" / "2026-001_pilot_test" / "03_konzept" / "extrakt.md"
    extrakt.write_text(f"# Extrakt\n\nCiting primary `runs/{rid}`.\n", encoding="utf-8")
    # Sync updated extrakt.md onto the branch via a quick jr run (same code tree).
    assert env.run_jr(["python", "code/run_null.py"], vorgang="sync-extrakt") == 0
    assert (
        registrator_main(
            [
                "--config",
                str(env.spine_toml),
                "vorlage",
                "--akte",
                "2026-001",
                "--primary",
                rid,
                "--signing-key",
                str(env.minister_key),
            ]
        )
        == 0
    )
    return rid


def test_blind_bundle_params_diff_strikes_and_reminders(
    pilot_env: PilotEnv, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reskript = pilot_env.write_reskript()
    pilot_env.init_akte(reskript, standard_code_files())

    # Vorlage 1 (with params.yaml changed from 20.0 -> 25.0)
    _prepare_vorlage(pilot_env, change_param=True)
    bundle1 = tmp_path / "bundle1.md"
    assert (
        clerk_main(
            ["--config", str(pilot_env.spine_toml), "bundle", "--akte", "2026-001", "--out", str(bundle1)]
        )
        == 0
    )
    err1 = capsys.readouterr().err
    assert "Fresh session" in err1
    text1 = bundle1.read_text(encoding="utf-8")
    assert "## Section A — Deterministic Evidence" in text1
    assert "## Section B — Aktenvermerke des Konzipisten" in text1
    assert "-flux_threshold: 20.0" in text1
    assert "+flux_threshold: 25.0" in text1
    for forbidden in ("korreferate_count", "vorlagen_count", "strikes"):
        assert forbidden not in text1

    # Staging a second bundle for the SAME Vorlage emits non-blocking duplicate reminder.
    bundle1b = tmp_path / "bundle1b.md"
    assert (
        clerk_main(
            ["--config", str(pilot_env.spine_toml), "bundle", "--akte", "2026-001", "--out", str(bundle1b)]
        )
        == 0
    )
    err1b = capsys.readouterr().err
    assert "already staged" in err1b

    # Non Placet #1 -> BEARBEITUNG, strikes=1
    votum1 = tmp_path / "votum1.md"
    votum1.write_text("# Votum 1\n\nSECRET_PRIOR_VOTUM_MARKER\n", encoding="utf-8")
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "file-votum",
                "--akte",
                "2026-001",
                "--file",
                str(votum1),
                "--verdict",
                "non-placet",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )

    # Vorlage 2 -> bundle must NOT leak prior votum OR audit counts!
    _prepare_vorlage(pilot_env, change_param=False)
    bundle2 = tmp_path / "bundle2.md"
    assert (
        clerk_main(
            ["--config", str(pilot_env.spine_toml), "bundle", "--akte", "2026-001", "--out", str(bundle2)]
        )
        == 0
    )
    text2 = bundle2.read_text(encoding="utf-8")
    assert "SECRET_PRIOR_VOTUM_MARKER" not in text2
    for forbidden in ("korreferate_count", "vorlagen_count", "strikes"):
        assert forbidden not in text2

    # Non Placet #2 (even on a different Vorlage!) -> IMPASSE, blocks jr with exit 42!
    votum2 = tmp_path / "votum2.md"
    votum2.write_text("# Votum 2\n\nSecond Non Placet.\n", encoding="utf-8")
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "file-votum",
                "--akte",
                "2026-001",
                "--file",
                str(votum2),
                "--verdict",
                "non-placet",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    assert pilot_env.run_jr(["python", "code/run_main.py"]) == 42

    # Signed Minister Impasse ruling resets strikes and resumes work.
    assert (
        registrator_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "impasse-ruling",
                "--akte",
                "2026-001",
                "--decision",
                "resume",
                "--note",
                "Resume after addressing Votum 2.",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )
    assert pilot_env.run_jr(["python", "code/run_main.py"]) == 0


def test_entsiegelung_records_even_on_nonzero_and_reminds_on_second(
    pilot_env: PilotEnv, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reskript = pilot_env.write_reskript()
    pilot_env.init_akte(reskript, standard_code_files())
    _prepare_vorlage(pilot_env)

    bundle = tmp_path / "bundle.md"
    assert (
        clerk_main(
            ["--config", str(pilot_env.spine_toml), "bundle", "--akte", "2026-001", "--out", str(bundle)]
        )
        == 0
    )
    votum = tmp_path / "votum.md"
    votum.write_text("# Votum\n\nPlacet.\n", encoding="utf-8")
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "file-votum",
                "--akte",
                "2026-001",
                "--file",
                str(votum),
                "--verdict",
                "placet",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )

    # First unsealing runs cleanly against read-only Verschlusssache.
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
    rec1 = json.loads(
        show_file(
            pilot_env.registratur_path,
            "refs/heads/akte/2026-001",
            "akten/2026-001_pilot_test/05_entsiegelung.json",
        )
    )
    assert rec1["metrics"]["recovery"] == 1.0
    assert rec1["counts_as_exploration"] is False

    # Second unsealing (even with failing exit code) still records and emits reminder.
    capsys.readouterr()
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
                "--",
                "python",
                "-c",
                "import sys; print('boom'); sys.exit(3)",
            ]
        )
        == 0
    )
    err2 = capsys.readouterr().err
    assert "already unsealed" in err2
    rec2 = json.loads(
        show_file(
            pilot_env.registratur_path,
            "refs/heads/akte/2026-001",
            "akten/2026-001_pilot_test/05_entsiegelung.json",
        )
    )
    assert rec2["exit_code"] == 3
    assert rec2["unseal_count"] == 2
    assert rec2["counts_as_exploration"] is True


def test_entsiegelung_save_outputs_preserves_files_after_cleanup(
    pilot_env: PilotEnv, tmp_path: Path
) -> None:
    reskript = pilot_env.write_reskript()
    pilot_env.init_akte(reskript, standard_code_files())
    _prepare_vorlage(pilot_env)

    bundle = tmp_path / "bundle.md"
    assert (
        clerk_main(
            ["--config", str(pilot_env.spine_toml), "bundle", "--akte", "2026-001", "--out", str(bundle)]
        )
        == 0
    )
    votum = tmp_path / "votum.md"
    votum.write_text("# Votum\n\nPlacet.\n", encoding="utf-8")
    assert (
        clerk_main(
            [
                "--config",
                str(pilot_env.spine_toml),
                "file-votum",
                "--akte",
                "2026-001",
                "--file",
                str(votum),
                "--verdict",
                "placet",
                "--signing-key",
                str(pilot_env.minister_key),
            ]
        )
        == 0
    )

    saved_dir = tmp_path / "minister_saved_outputs"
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
                "--save-outputs",
                str(saved_dir),
            ]
        )
        == 0
    )
    assert (saved_dir / "metrics.json").is_file()
    assert json.loads((saved_dir / "metrics.json").read_text(encoding="utf-8"))["recovery"] == 1.0
    assert (saved_dir / "selected.txt").read_text(encoding="utf-8").strip().splitlines() == ["s2", "s3"]
    assert list(pilot_env.work_root.glob("ik_run_*")) == []
