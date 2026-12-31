"""Schedule a fixed appliance power action without waiting for it to run."""
import json
import subprocess

from agathodaimon import _envelope
from agathodaimon._nidus.run import run
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt_fields import nullable_signal


DELAY_SECONDS = 2
SCHEDULE_FAILED = "appliance-power-schedule-failed"


def _schedule(action: str) -> dict:
    try:
        # The scheduled root command keeps its fixed executable.
        scheduled = systemctl(
            action,
            runner=lambda argv: run([
                "/usr/bin/systemd-run", "--no-block", f"--on-active={DELAY_SECONDS}",
                "/usr/bin/systemctl", *argv[1:],
            ]),
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return {"ok": False, "first_missing_signal": nullable_signal(SCHEDULE_FAILED)}
    if scheduled.returncode != 0:
        return {"ok": False, "first_missing_signal": nullable_signal(SCHEDULE_FAILED)}
    return {"ok": True, "first_missing_signal": None, "action": action, "delayedSeconds": DELAY_SECONDS}


def main(action: str) -> int:
    try:
        request = _envelope.read_fields()
    except _envelope.EnvelopeError:
        receipt = {"ok": False, "first_missing_signal": "appliance-power-request-invalid"}
    else:
        receipt = _envelope.attach(_schedule(action), request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
