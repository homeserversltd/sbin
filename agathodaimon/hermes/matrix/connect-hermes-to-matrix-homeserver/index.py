"""Connect the default Hermes profile to Matrix after birth (stdin only)."""
import sys
import time

from agathodaimon import _envelope
from agathodaimon._deed import send
from agathodaimon.hermes.matrix import _common
from agathodaimon._nidus.receipt import emit
from agathodaimon._nidus.receipt_fields import nullable_signal


def _uses_argv_payload() -> bool:
    # The shared CLI otherwise converts JSON argv and hand options to stdin.
    # Read the active invocation from its stdin carrier, not a second CLI module.
    words = getattr(sys.stdin, "staff_args", ())
    return bool(words and len(words) > (1 if "/" in words[0] else 3))


def main(arguments=None):
    started = time.monotonic()
    receipt = dict(homeserver="", user_id="", allowed_users="", allow_all_users=False,
                   token_stored_in_vault=False, mautrix_installed=False, mutation_performed=False,
                   gateway_restarted=False)
    token = None
    bot_password = None
    try:
        request = _envelope.read(
            known_fields=("homeserver", "access_token", "user_id", "allowed_users", "allow_all_users",
                          "verify_homeserver", "install_runtime", "restart_gateway",
                          "bot_username", "bot_password"),
            secret_bytes=("access_token", "bot_password"), quiet_on_tty=True,
        )
        token = request.secret_bytes.get("access_token")
        bot_password = request.secret_bytes.get("bot_password")
        if _uses_argv_payload():
            raise ValueError("Matrix connection payload must come from stdin")
        signal = _common.connect_state(_common.root(), request.payload, token, receipt,
                                       bot_password=bot_password)
    except (ValueError, RecursionError):
        signal = "hermes-matrix-input-invalid"
    finally:
        for buffer in (token, bot_password):
            if buffer is not None:
                _envelope.wipe_bytes(buffer)

    ok = signal == "none"
    receipt.update(ok=ok, first_missing_signal=nullable_signal(signal))
    send("sbin", "hermes-matrix-connect", ok, target="hermes-matrix", signal=signal,
         duration_ms=int((time.monotonic() - started) * 1000))
    return emit(receipt)