"""Tests for custody manifests, SSH signature checks, and bare Registratur protections."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from immediatkommission.custody import build_custody_manifest, verify_custody_manifest
from immediatkommission.errors import CustodyError, GitError
from immediatkommission.git_ops import (
    clone_branch,
    commit_all,
    create_tag,
    push_refs,
    run_git,
    verify_registratur_protections,
)
from immediatkommission.signatures import (
    sign_commit_args,
    sign_tag_args,
    verify_commit_signature,
    verify_tag_signature,
)
from conftest import PilotEnv


def test_custody_manifest_happy_and_failure_modes(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    f1 = vault / "a.txt"
    f2 = vault / "b.txt"
    f1.write_text("alpha", encoding="utf-8")
    f2.write_text("beta", encoding="utf-8")

    manifest = build_custody_manifest(vault)
    report = verify_custody_manifest(vault, manifest)
    assert report.ok is True
    assert report.checked_files == 2

    # Tampered byte fails deterministically.
    f1.write_text("alphX", encoding="utf-8")
    with pytest.raises(CustodyError, match="SHA-256 mismatch"):
        verify_custody_manifest(vault, manifest, strict=True)

    # Restore f1, delete f2 -> fails deterministically.
    f1.write_text("alpha", encoding="utf-8")
    f2.unlink()
    with pytest.raises(CustodyError, match="Missing custody file"):
        verify_custody_manifest(vault, manifest, strict=True)


def test_custody_manifest_detects_symlink_drift(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    targets = tmp_path / "targets"
    vault.mkdir()
    targets.mkdir()
    t1 = targets / "t1.txt"
    t2 = targets / "t2.txt"
    t1.write_text("same", encoding="utf-8")
    t2.write_text("same", encoding="utf-8")
    link = vault / "link.txt"
    try:
        os.symlink(t1, link)
    except OSError:
        pytest.skip("OS does not permit unprivileged symlinks")

    manifest = build_custody_manifest(vault)
    assert verify_custody_manifest(vault, manifest).ok is True

    link.unlink()
    os.symlink(t2, link)
    with pytest.raises(CustodyError, match="Symlink target drift"):
        verify_custody_manifest(vault, manifest, strict=True)


def test_ssh_signatures_commit_tag_rogue_and_lightweight(pilot_env: PilotEnv, tmp_path: Path) -> None:
    repo = clone_branch(pilot_env.registratur_path, tmp_path / "repo", branch="main")
    (repo / "note.txt").write_text("unsigned", encoding="utf-8")
    c_unsigned = commit_all(
        repo, "unsigned commit", author_name="Konzipist", author_email="k@local"
    )
    assert verify_commit_signature(repo, c_unsigned, pilot_env.allowed_signers_path).valid is False

    (repo / "note.txt").write_text("rogue", encoding="utf-8")
    c_rogue = commit_all(
        repo,
        "rogue signed",
        author_name="Rogue",
        author_email="r@local",
        signing_args=sign_commit_args(pilot_env.rogue_key),
    )
    assert verify_commit_signature(repo, c_rogue, pilot_env.allowed_signers_path).valid is False

    (repo / "note.txt").write_text("minister", encoding="utf-8")
    c_min = commit_all(
        repo,
        "minister signed",
        author_name=pilot_env.minister_principal,
        author_email=pilot_env.minister_principal,
        signing_args=sign_commit_args(pilot_env.minister_key),
    )
    info = verify_commit_signature(repo, c_min, pilot_env.allowed_signers_path)
    assert info.valid is True
    assert info.principal == pilot_env.minister_principal

    # Lightweight tag on a signed commit must be rejected!
    run_git(["tag", "lw/test", c_min], cwd=repo)
    lw_info = verify_tag_signature(repo, "lw/test", pilot_env.allowed_signers_path)
    assert lw_info.valid is False
    assert "lightweight" in lw_info.detail.lower()

    # Unsigned annotated tag rejected.
    create_tag(repo, "ann/unsigned", c_min, "unsigned", author_name="X", author_email="x@local")
    assert verify_tag_signature(repo, "ann/unsigned", pilot_env.allowed_signers_path).valid is False

    # Rogue signed tag rejected.
    create_tag(
        repo,
        "ann/rogue",
        c_min,
        "rogue",
        author_name="R",
        author_email="r@local",
        signing_args=sign_tag_args(pilot_env.rogue_key),
    )
    assert verify_tag_signature(repo, "ann/rogue", pilot_env.allowed_signers_path).valid is False

    # Minister signed tag passes.
    create_tag(
        repo,
        "ann/minister",
        c_min,
        "minister",
        author_name=pilot_env.minister_principal,
        author_email=pilot_env.minister_principal,
        signing_args=sign_tag_args(pilot_env.minister_key),
    )
    assert verify_tag_signature(repo, "ann/minister", pilot_env.allowed_signers_path).valid is True


def test_registratur_rejects_non_ff_and_deletes(pilot_env: PilotEnv, tmp_path: Path) -> None:
    prot = verify_registratur_protections(pilot_env.registratur_path)
    assert prot["ok"] is True

    repo = clone_branch(pilot_env.registratur_path, tmp_path / "repo", branch="main")
    run_git(["checkout", "-b", "akte/2026-099"], cwd=repo)
    (repo / "a.txt").write_text("one", encoding="utf-8")
    c1 = commit_all(repo, "c1", author_name="A", author_email="a@local")
    (repo / "a.txt").write_text("two", encoding="utf-8")
    c2 = commit_all(repo, "c2", author_name="A", author_email="a@local")
    create_tag(repo, "jr/2026-099/0001", c2, "tag1", author_name="A", author_email="a@local")
    push_refs(repo, ["refs/heads/akte/2026-099:refs/heads/akte/2026-099", "refs/tags/jr/2026-099/0001"])

    # Non-fast-forward force push rejected.
    with pytest.raises(GitError):
        run_git(["push", "--force", "origin", f"{c1}:refs/heads/akte/2026-099"], cwd=repo)

    # Branch delete rejected.
    with pytest.raises(GitError):
        run_git(["push", "origin", ":refs/heads/akte/2026-099"], cwd=repo)

    # Tag overwrite rejected (on POSIX/Git Bash hooks work; skip only if shell hook cannot run).
    overwrite = run_git(
        ["push", "--force", "origin", f"{c1}:refs/tags/jr/2026-099/0001"],
        cwd=repo,
        check=False,
    )
    assert overwrite.returncode != 0
    delete_tag = run_git(
        ["push", "origin", ":refs/tags/jr/2026-099/0001"],
        cwd=repo,
        check=False,
    )
    assert delete_tag.returncode != 0
