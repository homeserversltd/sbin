"""Caduceus config-seat PIN binding and verification launcher.

Binding reads the current appliance PIN and raw skeleton identity as root,
holds the Ed25519 signer only in staff memory, and projects public data.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from io import StringIO
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import agathodaimon.lib.sacred_credential.index as sacred_credential

_BOUND: sacred_credential.DerivedCaduceusSigner | None = None


from agathodaimon._nidus.receipt_fields import nullable_signal
def identity_hex(skeleton: bytes) -> str:
    """Lowercase SHA-256 identity of the raw skeleton bytes."""
    return hashlib.sha256(skeleton).hexdigest()


def seed_bytes(identity: str, pin: str) -> bytes:
    if len(identity) != 64 or any(char not in "0123456789abcdef" for char in identity):
        raise ValueError("agathodaimon-staff-identity-invalid")
    return hashlib.sha256(identity.encode("ascii") + b"\x00" + pin.encode("utf-8")).digest()


def private_key(identity: str, pin: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed_bytes(identity, pin))


def _unbound_signal(exc: Exception) -> str:
    return str(exc) or "agathodaimon-derived-unbound"


def _project(signer: sacred_credential.DerivedCaduceusSigner, *, operation: str) -> dict[str, Any]:
    return {
        "ok": True,
        "operation": operation,
        "posture": "DERIVED_BOUND",
        "identity": signer.identity_sha256,
        "publicKey": signer.public_key_hex,
        "epoch": signer.signer_epoch,
        "derivation": "sha256(identity_ascii + 0x00 + pin_utf8)",
        "first_missing_signal": None,
    }


def bind_derived() -> dict[str, Any]:
    """Read the config PIN seat and replace the in-memory signing seat."""
    global _BOUND
    try:
        fresh = sacred_credential.bind_derived_caduceus()
    except sacred_credential.CaduceusAccessRefused as exc:
        if _BOUND is not None:
            _BOUND.close()
            _BOUND = None
        return {
            "ok": False,
            "operation": "bind",
            "posture": "UNBOUND",
            "first_missing_signal": nullable_signal(_unbound_signal(exc)),
        }
    if _BOUND is not None:
        _BOUND.close()
    _BOUND = fresh
    return _project(fresh, operation="bind")


def verify_derived(pin: str, expected_public_key: str | None = None) -> dict[str, Any]:
    """Derive the presented PIN under root custody and compare only public verifier material.

    The one-shot sudo launcher has no staff-memory continuity with startup bind;
    the serving Rust process carries the public key and passes it back here.
    """
    expected = expected_public_key or (_BOUND.public_key_hex if _BOUND else None)
    if not expected:
        return {
            "ok": False,
            "operation": "verify",
            "posture": "UNBOUND",
            "verified": False,
            "first_missing_signal": "agathodaimon-derived-unbound",
        }
    try:
        candidate = sacred_credential.verify_and_derive_caduceus(pin)
    except sacred_credential.CaduceusAccessRefused as exc:
        return {
            "ok": False,
            "operation": "verify",
            "posture": "DERIVED_BOUND",
            "verified": False,
            "first_missing_signal": nullable_signal(_unbound_signal(exc)),
        }
    try:
        verified = hmac.compare_digest(candidate.public_key_hex, expected)
        return {
            "ok": verified,
            "operation": "verify",
            "posture": "DERIVED_BOUND",
            "verified": verified,
            "first_missing_signal": None if verified else "exousia-pin-wrong",
        }
    finally:
        candidate.close()


def atomic_change_pin(old_pin: str, new_pin: str) -> dict[str, Any]:
    """Compare the live config PIN, atomically change it, then rebind."""
    if not new_pin:
        return {
            "ok": False,
            "operation": "atomic-change-pin",
            "posture": "DERIVED_BOUND" if _BOUND else "UNBOUND",
            "first_missing_signal": "exousia-pin-new-missing",
        }
    try:
        sacred_credential.change_caduceus_pin(old_pin, new_pin)
    except sacred_credential.CaduceusAccessRefused as exc:
        return {
            "ok": False,
            "operation": "atomic-change-pin",
            "posture": "DERIVED_BOUND" if _BOUND else "UNBOUND",
            "verified": False,
            "first_missing_signal": nullable_signal(_unbound_signal(exc)),
        }
    rebound = bind_derived()
    if not rebound.get("ok"):
        return {**rebound, "operation": "atomic-change-pin", "posture": "STALE_DERIVED"}
    return {**rebound, "operation": "atomic-change-pin", "rotated": True}


def reset_default_pin() -> dict[str, Any]:
    """Restore the config PIN seat from the birth-sealed factory default."""
    try:
        sacred_credential.reset_caduceus_pin_to_provisioned_default()
    except sacred_credential.CaduceusAccessRefused as exc:
        return {
            "ok": False,
            "operation": "reset-default-pin",
            "posture": "DERIVED_BOUND" if _BOUND else "UNBOUND",
            "first_missing_signal": nullable_signal(_unbound_signal(exc)),
        }
    rebound = bind_derived()
    if not rebound.get("ok"):
        return {**rebound, "operation": "reset-default-pin", "posture": "STALE_DERIVED"}
    return {**rebound, "operation": "reset-default-pin", "reset": True}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agathodaimon-sacred-credential")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("bind")
    commands.add_parser("verify")
    commands.add_parser("atomic-change-pin")
    commands.add_parser("reset-default-pin")
    # Keep the front door's transition retry when no argv was supplied in an envelope.
    argument_sets = [argv]
    if argv == [] and isinstance(sys.stdin, StringIO):
        from agathodaimon._envelope import SCHEMA

        try:
            request = json.loads(sys.stdin.getvalue())
        except (ValueError, RecursionError):
            request = None
        if isinstance(request, dict) and request.get("schema") == SCHEMA:
            transition, payload = request.get("transition"), request.get("payload")
            supplied = payload.get("args") if isinstance(payload, dict) else None
            explicit_args = isinstance(supplied, list) and all(isinstance(arg, str) for arg in supplied)
            if isinstance(transition, str) and not explicit_args:
                argument_sets.append([transition.rstrip("/").rsplit("/", 1)[-1]])
    for arguments in argument_sets:
        try:
            args = parser.parse_args(arguments)
            break
        except SystemExit as exc:
            if exc.code == 0:
                return 0
            if exc.code != 2:
                raise
    else:
        print(json.dumps({"ok": False, "first_missing_signal": "agathodaimon-lib-bind-derived-arguments-invalid",
                          "mutation_performed": False}))
        return 2
    if args.command == "bind":
        value = bind_derived()
    elif args.command == "verify":
        payload = json.load(sys.stdin)
        value = verify_derived(payload["pin"], payload["publicKey"])
    elif args.command == "atomic-change-pin":
        payload = json.load(sys.stdin)
        value = atomic_change_pin(payload["oldPin"], payload["newPin"])
    else:
        value = reset_default_pin()
    print(json.dumps(value, sort_keys=True))
    return 0 if value.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
