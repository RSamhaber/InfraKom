"""Tests for config loading, YAML front-matter validation, and zero-LLM Spine invariant."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from immediatkommission.config import load_client_config, load_spine_config
from immediatkommission.errors import ConfigError, GateError
from immediatkommission.frontmatter import parse_reskript, parse_signatur, render_frontmatter


def test_spine_config_loads_and_env_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "spine.toml"
    cfg_file.write_text(
        "\n".join(
            [
                'registratur_path = "reg.git"',
                'vault_path = "vault"',
                'verschlusssache_path = "vs"',
                'allowed_signers_path = "allowed_signers"',
                'state_dir = "state"',
                'work_root = "work"',
                'runner_backend = "venv"',
                "size_guard_bytes = 2048",
                "[runner_global_cache_env]",
                'MPLCONFIGDIR = "/opt/mpl"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    cfg = load_spine_config(cfg_file)
    assert cfg.registratur_path == (tmp_path / "reg.git").resolve()
    assert cfg.runner_backend == "venv"
    assert cfg.size_guard_bytes == 2048
    assert cfg.runner_global_cache_env == {"MPLCONFIGDIR": "/opt/mpl"}

    monkeypatch.setenv("IK_RUNNER_BACKEND", "docker")
    monkeypatch.setenv("IK_RUNNER_IMAGE", "my-runner:1.0")
    monkeypatch.setenv("IK_SIZE_GUARD_BYTES", "4096")
    cfg2 = load_spine_config(cfg_file)
    assert cfg2.runner_backend == "docker"
    assert cfg2.runner_image == "my-runner:1.0"
    assert cfg2.size_guard_bytes == 4096


def test_spine_config_rejects_invalid_backend(tmp_path: Path) -> None:
    cfg_file = tmp_path / "spine.toml"
    cfg_file.write_text(
        "\n".join(
            [
                'registratur_path = "reg.git"',
                'vault_path = "vault"',
                'verschlusssache_path = "vs"',
                'allowed_signers_path = "allowed_signers"',
                'state_dir = "state"',
                'work_root = "work"',
                'runner_backend = "kubernetes"',
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Invalid runner_backend"):
        load_spine_config(cfg_file)


def test_client_config_requires_target_or_transport(tmp_path: Path) -> None:
    cfg_file = tmp_path / "client.toml"
    cfg_file.write_text("size_guard_bytes = 1024\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="ssh_target"):
        load_client_config(cfg_file)


def test_parse_reskript_valid_confirmatory_and_exploratory() -> None:
    conf_md = (
        "---\n"
        "akte_id: 2026-001\n"
        "slug: sky_test\n"
        "confirmatory: true\n"
        "question_type: detection\n"
        "pruefverfahren:\n"
        "  kind: injektion\n"
        "  independent_unit: sky_field\n"
        "  verschlusssache: injections.json\n"
        "  pass_fail_criterion: recovery >= 0.8\n"
        "replay:\n"
        "  mode: full\n"
        "  tolerance:\n"
        "    default_rel: 1e-5\n"
        "    default_abs: 1e-8\n"
        "    metrics:\n"
        "      n_selected:\n"
        "        exact: true\n"
        "caps:\n"
        "  max_consecutive_failures: 3\n"
        "  max_runs_since_checkpoint: 12\n"
        "params_file: code/params.yaml\n"
        "pflichtlaeufe:\n"
        '  null_wfi: "python code/run_null.py"\n'
        "---\n\nBody text.\n"
    )
    spec, body = parse_reskript(conf_md)
    assert spec.akte_id == "2026-001"
    assert spec.confirmatory is True
    assert spec.replay_mode == "full"
    assert spec.replay_tolerance["default_rel"] == pytest.approx(1e-5)
    assert spec.pflichtlaeufe == {"null_wfi": "python code/run_null.py"}
    assert "Body text." in body

    # Roundtrip through render_frontmatter
    rt_spec, _ = parse_reskript(render_frontmatter(spec.raw) + "\n" + body)
    assert rt_spec.pflichtlaeufe == spec.pflichtlaeufe
    assert rt_spec.max_runs_since_checkpoint == 12

    expl_md = (
        "---\n"
        "akte_id: 2026-002\n"
        "slug: explore\n"
        "confirmatory: false\n"
        "question_type: exploratory\n"
        "pruefverfahren: {}\n"
        "replay:\n"
        "  mode: entsiegelung-only\n"
        "caps:\n"
        "  max_consecutive_failures: 2\n"
        "  max_runs_since_checkpoint: 5\n"
        "---\n\nExploratory.\n"
    )
    espec, _ = parse_reskript(expl_md)
    assert espec.confirmatory is False
    assert espec.replay_mode == "entsiegelung-only"


@pytest.mark.parametrize(
    "bad_md,match",
    [
        (
            "---\nakte_id: 2026-001\nslug: a\nconfirmatory: true\nquestion_type: detection\n"
            "pruefverfahren:\n  kind: none\n"
            "replay:\n  mode: full\ncaps:\n  max_consecutive_failures: 2\n  max_runs_since_checkpoint: 5\n---\n",
            "pruefverfahren.kind",
        ),
        (
            "---\nakte_id: 2026-001\nslug: a\nconfirmatory: false\nquestion_type: exploratory\n"
            "replay:\n  mode: bogus\ncaps:\n  max_consecutive_failures: 2\n  max_runs_since_checkpoint: 5\n---\n",
            "replay.mode",
        ),
        (
            "---\nakte_id: 2026-001\nslug: a\nconfirmatory: false\nquestion_type: exploratory\n"
            "replay:\n  mode: smoke\ncaps:\n  max_consecutive_failures: 2\n  max_runs_since_checkpoint: 5\n---\n",
            "smoke_command",
        ),
    ],
)
def test_parse_reskript_rejects_invalid_specs(bad_md: str, match: str) -> None:
    with pytest.raises(GateError, match=match):
        parse_reskript(bad_md)


def test_parse_signatur_validation() -> None:
    data, body = parse_signatur("---\ndecision: mundum\n---\nApproved.\n")
    assert data["decision"] == "MUNDUM"
    assert body.strip() == "Approved."
    with pytest.raises(GateError, match="decision"):
        parse_signatur("---\ndecision: maybe\n---\n")


def test_zero_llm_spine_no_forbidden_imports() -> None:
    forbidden = {
        "openai",
        "anthropic",
        "google.genai",
        "litellm",
        "ollama",
        "urllib.request",
        "http.client",
        "requests",
        "httpx",
    }
    pkg_dir = Path(__file__).resolve().parents[1] / "src" / "immediatkommission"
    py_files = sorted(pkg_dir.glob("*.py"))
    assert len(py_files) >= 10
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden, f"{py_file.name} imports {alias.name}"
                    top = alias.name.split(".")[0]
                    assert top not in forbidden, f"{py_file.name} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in forbidden, f"{py_file.name} imports from {node.module}"
                top = node.module.split(".")[0]
                assert top not in forbidden, f"{py_file.name} imports from {node.module}"
