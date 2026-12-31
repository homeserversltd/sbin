"""Native Transmission service key replace stop."""
from __future__ import annotations

from typing import Any

from agathodaimon.transmission import _keys, runtime as rt
from agathodaimon.transmission._keys import (
    _create_and_readback, _fail, _read_native_unit_state, _receipt, _restart_native_if_active,
    _service_names, _signal, _step, _vault_mount_proven,
)


_BAND = "network/transmission-service-keys/set-the-username-and-password-of-a-transmission-service-other-than-the-daemon"


def _replace(service_field, username_field, password_field) -> dict[str, Any]:
    service_present, service_value = service_field
    username_present, username_value = username_field
    password_present, password_value = password_field
    del username_field, password_field
    receipt = _receipt("replace")
    if not _vault_mount_proven():
        return _fail(receipt, "transmission-vault-locked")
    username_buffer = bytearray()
    password_buffer = bytearray()
    username_value_ref = username_value
    password_value_ref = password_value
    try:
        _providers, names = _service_names()
        receipt["services"] = names
        if (not service_present or not isinstance(service_value, str)
                or service_value not in names):
            return _fail(receipt, "transmission-key-service-invalid")
        service = service_value
        receipt["service"] = service
        validation = _step(
            receipt, "credential-input-validation",
            {"usernamePresent": username_present, "passwordPresent": password_present},
            False, "validate-stdin-credentials", {"valid": False},
        )
        if (not username_present or not password_present
                or not isinstance(username_value_ref, str)
                or not isinstance(password_value_ref, str)
                or not username_value_ref or not password_value_ref
                or any(character in username_value_ref for character in "\r\n\x00")
                or any(character in password_value_ref for character in "\r\n\x00")):
            return _fail(receipt, "transmission-key-credentials-invalid")
        try:
            username_buffer.extend(username_value_ref.encode("utf-8"))
            password_buffer.extend(password_value_ref.encode("utf-8"))
        except UnicodeError:
            return _fail(receipt, "transmission-key-credentials-invalid")
        validation["observed"] = {
            "usernameLength": len(username_buffer), "passwordLength": len(password_buffer),
        }
        validation["finalState"] = {"valid": True}
        if not username_buffer or not password_buffer:
            return _fail(receipt, "transmission-key-credentials-invalid")
        unit_state = None
        if service == "transmission":
            unit_state = _read_native_unit_state(receipt, step="replace-unit-state-readback")
            if unit_state is None:
                return receipt
        if not _create_and_readback(receipt, service, username_buffer, password_buffer):
            return receipt
        if unit_state is not None:
            return _restart_native_if_active(receipt, unit_state, step="replace-native-unit-restart")
        receipt["ok"] = True
        receipt["first_missing_signal"] = None
        return receipt
    except rt.TransmissionError as failure:
        return _fail(receipt, _signal(failure, "transmission-keys-replace-failed"))
    except Exception:
        return _fail(receipt, "transmission-keys-replace-failed")
    finally:
        for buffer in (username_buffer, password_buffer):
            buffer[:] = b"\x00" * len(buffer)
        username_value_ref = None
        password_value_ref = None
        service_value = None
        username_value = None
        password_value = None


def main(argv=None, *, request=_keys._UNREAD, stamp_band=True) -> int:
    del argv
    return _keys._run_key_action(
        "replace", _replace, request=request, stamp_band=stamp_band,
        band=_BAND if stamp_band else _keys.LEGACY_BAND,
        fields=("service", "username", "password"),
    )


if __name__ == "__main__":
    raise SystemExit(main())
