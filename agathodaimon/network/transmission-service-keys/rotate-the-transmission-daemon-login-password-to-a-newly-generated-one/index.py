"""Native Transmission service key rotate stop."""
from __future__ import annotations

import secrets
from typing import Any

from agathodaimon.transmission import _keys, runtime as rt
from agathodaimon.transmission._keys import (
    _create_and_readback, _fail, _read_native_unit_state, _receipt, _restart_native_if_active,
    _service_names, _signal, _step, _vault_mount_proven,
)


_BAND = "network/transmission-service-keys/rotate-the-transmission-daemon-login-password-to-a-newly-generated-one"
_ROTATION_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _rotate(service_field=(True, "transmission")) -> dict[str, Any]:
    service_present, service_value = service_field
    receipt = _receipt("rotate")
    if not _vault_mount_proven():
        return _fail(receipt, "transmission-vault-locked")
    username_buffer = bytearray()
    password_buffer = bytearray()
    username_value = None
    credentials = None
    try:
        _providers, names = _service_names()
        receipt["services"] = names
        if not service_present or not isinstance(service_value, str) or service_value != "transmission":
            return _fail(receipt, "transmission-key-service-invalid")
        service = "transmission"
        receipt["service"] = service
        export_step = _step(
            receipt, "existing-credential-readback", {"service": service}, False,
            "export-existing-username", {"usernameObserved": False},
        )
        try:
            with rt.exported_credentials(service) as credentials:
                username_value = credentials[0]
                if (not isinstance(username_value, str) or not username_value
                        or any(character in username_value for character in "\r\n\x00")):
                    return _fail(receipt, "transmission-key-export-invalid")
                username_buffer.extend(username_value.encode("utf-8"))
                export_step["observed"] = {"usernameLength": len(username_buffer)}
                export_step["finalState"] = {"usernameObserved": True}
        except rt.TransmissionError as failure:
            return _fail(receipt, _signal(failure, "transmission-key-export-failed"))
        except Exception:
            return _fail(receipt, "transmission-key-export-failed")
        credentials = None
        username_value = None
        if not username_buffer:
            return _fail(receipt, "transmission-key-export-invalid")

        unit_state = _read_native_unit_state(receipt, step="rotate-unit-state-readback")
        if unit_state is None:
            return receipt

        password_buffer.extend(secrets.choice(_ROTATION_ALPHABET) for _ in range(32))
        if not _create_and_readback(receipt, service, username_buffer, password_buffer):
            return receipt
        return _restart_native_if_active(receipt, unit_state, step="rotate-native-unit-restart")
    except rt.TransmissionError as failure:
        return _fail(receipt, _signal(failure, "transmission-keys-rotate-failed"))
    except Exception:
        return _fail(receipt, "transmission-keys-rotate-failed")
    finally:
        for buffer in (username_buffer, password_buffer):
            buffer[:] = b"\x00" * len(buffer)
        credentials = None
        username_value = None
        service_value = None


def main(argv=None, *, request=_keys._UNREAD, stamp_band=True) -> int:
    del argv
    return _keys._run_key_action(
        "rotate", _rotate, request=request, stamp_band=stamp_band,
        band=_BAND if stamp_band else _keys.LEGACY_BAND,
        # The verbatim door always rotates the daemon. The alias retains
        # its historical requirement to name the daemon explicitly.
        fields=() if stamp_band else ("service",),
    )


if __name__ == "__main__":
    raise SystemExit(main())
