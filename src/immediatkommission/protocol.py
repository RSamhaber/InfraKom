"""Framed stdin/stdout wire protocol between Node 1 `jr` and Node 2 `jr-submit`."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from .errors import ProtocolError
from .guard import sha256_bytes

PROTOCOL_VERSION = 1


@dataclass(frozen=True)
class SubmitRequest:
    akte_id: str
    command: list[str]
    snapshot_bytes: bytes
    snapshot_sha256: str
    vorgang: str = ""
    note: str = ""
    inputs: list[str] = field(default_factory=list)
    excluded_files: list[dict[str, Any]] = field(default_factory=list)
    client_info: dict[str, Any] = field(default_factory=dict)


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise ProtocolError(
                f"Unexpected EOF while reading snapshot payload ({remaining} bytes remaining)"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def write_request(stream: BinaryIO, req: SubmitRequest) -> None:
    if sha256_bytes(req.snapshot_bytes) != req.snapshot_sha256:
        raise ProtocolError("Outgoing snapshot SHA-256 does not match payload bytes")
    header = {
        "protocol_version": PROTOCOL_VERSION,
        "akte_id": req.akte_id,
        "command": list(req.command),
        "vorgang": req.vorgang,
        "note": req.note,
        "inputs": list(req.inputs),
        "excluded_files": list(req.excluded_files),
        "snapshot_bytes": len(req.snapshot_bytes),
        "snapshot_sha256": req.snapshot_sha256,
        "client_info": dict(req.client_info),
    }
    line = (json.dumps(header, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    stream.write(line)
    stream.write(req.snapshot_bytes)
    stream.flush()


def read_request(stream: BinaryIO, *, max_snapshot_bytes: int) -> SubmitRequest:
    raw_header = stream.readline()
    if not raw_header:
        raise ProtocolError("Empty request received by jr-submit")
    if len(raw_header) > 1024 * 1024:
        raise ProtocolError("Request header exceeds 1 MiB limit")
    try:
        header = json.loads(raw_header.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON request header: {exc}") from exc
    if not isinstance(header, dict):
        raise ProtocolError("Request header must be a JSON object")

    if header.get("protocol_version") != PROTOCOL_VERSION:
        raise ProtocolError(
            f"Unsupported protocol_version {header.get('protocol_version')!r}; expected {PROTOCOL_VERSION}"
        )

    akte_id = str(header.get("akte_id") or "").strip()
    if not akte_id:
        raise ProtocolError("Request missing akte_id")

    command = header.get("command")
    if not isinstance(command, list) or not command or not all(isinstance(c, str) and c for c in command):
        raise ProtocolError("Request 'command' must be a non-empty list of strings")

    try:
        snap_len = int(header["snapshot_bytes"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ProtocolError("Request missing valid integer snapshot_bytes") from exc
    if snap_len < 0 or snap_len > max_snapshot_bytes:
        raise ProtocolError(
            f"snapshot_bytes out of bounds: {snap_len} (max {max_snapshot_bytes})"
        )

    expected_sha = str(header.get("snapshot_sha256") or "").strip().lower()
    if len(expected_sha) != 64:
        raise ProtocolError("Request missing valid 64-hex snapshot_sha256")

    inputs = header.get("inputs") or []
    if not isinstance(inputs, list) or not all(isinstance(x, str) for x in inputs):
        raise ProtocolError("Request 'inputs' must be a list of strings")

    excluded = header.get("excluded_files") or []
    if not isinstance(excluded, list):
        raise ProtocolError("Request 'excluded_files' must be a list")

    client_info = header.get("client_info") or {}
    if not isinstance(client_info, dict):
        raise ProtocolError("Request 'client_info' must be a dict")

    payload = _read_exact(stream, snap_len)
    actual_sha = sha256_bytes(payload)
    if actual_sha != expected_sha:
        raise ProtocolError(
            f"Snapshot SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
        )

    return SubmitRequest(
        akte_id=akte_id,
        command=command,
        snapshot_bytes=payload,
        snapshot_sha256=actual_sha,
        vorgang=str(header.get("vorgang") or "").strip(),
        note=str(header.get("note") or "").strip(),
        inputs=inputs,
        excluded_files=excluded,
        client_info=client_info,
    )


def write_response(stream: BinaryIO, payload: dict[str, Any]) -> None:
    line = (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    stream.write(line)
    stream.flush()


def read_response(stream: BinaryIO) -> dict[str, Any]:
    raw_line = stream.readline()
    if not raw_line:
        raise ProtocolError("Empty response received from jr-submit")
    try:
        data = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON response from jr-submit: {exc}") from exc
    if not isinstance(data, dict):
        raise ProtocolError("jr-submit response must be a JSON object")
    return data
