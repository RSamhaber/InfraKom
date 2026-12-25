"""SSH signature creation and verification against `allowed_signers`."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .errors import SignatureError
from .git_ops import object_type, run_git

_GOOD_SIG_RE = re.compile(r'Good "git" signature for (\S+)', re.IGNORECASE)


@dataclass(frozen=True)
class SignatureInfo:
    valid: bool
    principal: str = ""
    detail: str = ""


def _require_signing_key(signing_key: Path) -> Path:
    key = signing_key.expanduser().resolve()
    if not key.is_file():
        raise SignatureError(f"Signing key file not found: {key}")
    return key


def sign_commit_args(signing_key: Path) -> list[str]:
    key = _require_signing_key(signing_key)
    return [
        "-c",
        "gpg.format=ssh",
        "-c",
        f"user.signingkey={key.as_posix()}",
        "-c",
        "commit.gpgsign=true",
    ]


def sign_tag_args(signing_key: Path) -> list[str]:
    key = _require_signing_key(signing_key)
    return [
        "-c",
        "gpg.format=ssh",
        "-c",
        f"user.signingkey={key.as_posix()}",
    ]


def _verify_config_args(allowed_signers: Path) -> list[str]:
    signers = allowed_signers.expanduser().resolve()
    if not signers.is_file():
        raise SignatureError(f"allowed_signers file not found: {signers}")
    return [
        "-c",
        "gpg.format=ssh",
        "-c",
        f"gpg.ssh.allowedSignersFile={signers.as_posix()}",
    ]


def verify_commit_signature(repo: Path, rev: str, allowed_signers: Path) -> SignatureInfo:
    args = [*_verify_config_args(allowed_signers), "verify-commit", rev]
    res = run_git(args, cwd=repo, check=False)
    output = f"{res.stdout}\n{res.stderr}".strip()
    if res.returncode != 0:
        return SignatureInfo(valid=False, detail=output or "unsigned or untrusted commit")
    match = _GOOD_SIG_RE.search(output)
    if not match:
        return SignatureInfo(valid=False, detail=output or "missing good-signature marker")
    return SignatureInfo(valid=True, principal=match.group(1), detail=output)


def verify_tag_signature(repo: Path, tag_name: str, allowed_signers: Path) -> SignatureInfo:
    ref = tag_name if tag_name.startswith("refs/tags/") else f"refs/tags/{tag_name}"
    obj_t = object_type(repo, ref)
    if obj_t is None:
        return SignatureInfo(valid=False, detail=f"tag {tag_name} does not exist")
    if obj_t != "tag":
        return SignatureInfo(
            valid=False,
            detail=f"tag {tag_name} is a lightweight tag ({obj_t}), signed annotated tag required",
        )
    args = [*_verify_config_args(allowed_signers), "verify-tag", tag_name]
    res = run_git(args, cwd=repo, check=False)
    output = f"{res.stdout}\n{res.stderr}".strip()
    if res.returncode != 0:
        return SignatureInfo(valid=False, detail=output or "unsigned or untrusted tag")
    match = _GOOD_SIG_RE.search(output)
    if not match:
        return SignatureInfo(valid=False, detail=output or "missing good-signature marker")
    return SignatureInfo(valid=True, principal=match.group(1), detail=output)


def require_valid_commit_signature(repo: Path, rev: str, allowed_signers: Path) -> SignatureInfo:
    info = verify_commit_signature(repo, rev, allowed_signers)
    if not info.valid:
        raise SignatureError(
            f"Commit {rev} does not carry a valid Minister SSH signature: {info.detail}"
        )
    return info


def require_valid_tag_signature(repo: Path, tag_name: str, allowed_signers: Path) -> SignatureInfo:
    info = verify_tag_signature(repo, tag_name, allowed_signers)
    if not info.valid:
        raise SignatureError(
            f"Tag {tag_name} does not carry a valid Minister SSH signature: {info.detail}"
        )
    return info
