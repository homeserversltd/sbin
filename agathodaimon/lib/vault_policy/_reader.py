"""Shared, no-follow vault policy and mountinfo readers."""
from __future__ import annotations

import json
import os
import re
import stat
from typing import Any


POLICY_SCHEMA = "caduceus.vault_policy.v1"
LEGACY_POLICY_SCHEMA = "fulcrum.keyman.vault_policy.v1"
POLICY_MODE = "separate_luks_vault"
POLICY_NAME = ".keyman-vault-policy.json"
POLICY_UNLOCKS = {"crypttab_keyfile", "manual_passphrase"}
_OCTAL_ESCAPE = re.compile(r"\\([0-7]{3})")


def decode_mountinfo(value: str) -> str:
    return _OCTAL_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), value)


def read_regular_at(directory_fd: int, name: str) -> tuple[bytes, os.stat_result]:
    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0),
        dir_fd=directory_fd,
    )
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError("vault-file-not-regular")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), metadata
    finally:
        os.close(fd)


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"vault-policy-invalid-json-constant:{value}")


def read_policy(
    parent_fd: int,
) -> tuple[dict[str, Any], os.stat_result | None, bytes] | None:
    try:
        content, metadata = read_regular_at(parent_fd, POLICY_NAME)
    except FileNotFoundError:
        return (
            {
                "schema": POLICY_SCHEMA,
                "mode": POLICY_MODE,
                "unlock": "manual_passphrase",
            },
            None,
            b"",
        )
    except OSError:
        return None

    try:
        document = json.loads(content.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    schema = document.get("schema")
    observed_unlock = document.get("unlock")
    if (
        not isinstance(schema, str)
        or schema not in {POLICY_SCHEMA, LEGACY_POLICY_SCHEMA}
        or document.get("mode") != POLICY_MODE
        or not isinstance(observed_unlock, str)
        or observed_unlock not in POLICY_UNLOCKS
    ):
        return None
    return document, metadata, content
