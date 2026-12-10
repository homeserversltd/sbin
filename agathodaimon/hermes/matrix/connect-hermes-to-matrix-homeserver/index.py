"""Connect the default Hermes profile to Matrix after birth (stdin only)."""
import sys
import time

from agathodaimon import _envelope
from agathodaimon._deed import send
from agathodaimon.hermes.matrix import _common
from agathodaimon.lib.receipts.index import emit


def _uses_argv_payload() -> bool:
    # The shared CLI otherwise converts JSON argv and hand options to stdin.
    # The carrier belongs to the active CLI, whether run as a script or imported
    # by the daemon; importing the CLI here could read a second module instance.
    frontend = sys.modules.get(type(sys.stdin).__module__)
    words = getattr(frontend, "_front_args", ())
    return bool(words and len(words) > (1 if "/" in words[0] else 3))


def main(arguments=None):
    started = time.monotonic()
    receipt = dict(homeserver="", user_id="", allowed_users="", allow_all_users=False,
                   token_stored_in_vault=False, mautrix_installed=False, mutationPerformed=False,
                   gateway_restarted=False)
    token = None
    try:
        request = _envelope.read(
            known_fields=("homeserver", "access_token", "user_id", "allowed_users", "allow_all_users",
                          "verify_homeserver", "install_runtime", "restart_gateway"),
            secret_bytes=("access_token",), quiet_on_tty=True,
        )
        token = request.secret_bytes.get("access_token")
        if _uses_argv_payload():
            raise ValueError("Matrix connection payload must come from stdin")
        signal = _common.connect_state(_common.root(), request.payload, token, receipt)
    except (ValueError, RecursionError):
        signal = "hermes-matrix-input-invalid"
    finally:
        if token is not None:
            _envelope.wipe_bytes(token)

    ok = signal == "none"
    receipt.update(ok=ok, firstMissingSignal=signal)
    send("sbin", "hermes-matrix-connect", ok, target="hermes-matrix", signal=signal,
         duration_ms=int((time.monotonic() - started) * 1000))
    return emit(receipt)