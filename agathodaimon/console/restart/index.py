"""Bounded console restart degrees for Sunshine and SDDM."""
from __future__ import annotations
import json, subprocess

from agathodaimon import _envelope
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt_fields import nullable_signal

OWNER="owner"
SUNSHINE_UNIT="app-dev.lizardbyte.app.Sunshine.service"; SEAT_UNIT="sddm.service"


def _result(argv, completed=None, *, error=None):
    if error is not None: return {"argv":argv,"ok":False,"exit_code":None,"stdout":"","stderr":error}
    return {"argv":argv,"ok":completed.returncode==0,"exit_code":completed.returncode,"stdout":completed.stdout[-1200:].strip(),"stderr":completed.stderr[-1200:].strip()}


def _command(*args):
    argv = ["systemctl", *args]
    try: return _result(argv, systemctl(*args, timeout=30))
    except (OSError,subprocess.SubprocessError) as exc: return _result(argv,error=f"{type(exc).__name__}: {exc}")


def _unit_state(unit,user):
    args = [*_scope(user), "show", unit, "--property=LoadState", "--value"]
    argv = ["systemctl", *args]
    try: c=systemctl(*args, timeout=30)
    except (OSError,subprocess.SubprocessError) as exc: return False,[_result(argv,error=f"{type(exc).__name__}: {exc}")]
    return c.returncode==0 and c.stdout.strip()=="loaded",[_result(argv,c)]


def _scope(user):
    return ["--user", "-M", f"{OWNER}@.host"] if user else []


def _refusal(degree,signal,*,command_results=None,**fields):
    return {"ok":False,"degree":degree,"units_touched":[],"processes_touched":[],"command_results":command_results or [],"mutation_performed":False,"first_missing_signal":nullable_signal(signal),**fields}


def restart(degree):
    if degree not in {"stream","seat"}: return _refusal(degree,"console-restart-degree-required-one-of-stream-seat")
    unit=SUNSHINE_UNIT if degree=="stream" else SEAT_UNIT; user=degree=="stream"; present,checks=_unit_state(unit,user)
    base={"ok":False,"degree":degree,"units_touched":[],"processes_touched":[],"command_results":checks,"mutation_performed":False,"first_missing_signal":f"console-restart-{degree}-unit-absent","target_unit":unit}
    if not present: return base
    outcome=_command(*_scope(user), "restart", unit); results=[*checks,outcome]
    attempted={**base,"units_touched":[unit],"command_results":results,"mutation_performed":True}
    if not outcome["ok"]: return {**attempted,"first_missing_signal":f"console-restart-{degree}-command-failed"}
    readback=_command(*_scope(user), "is-active", unit); results.append(readback); active=readback["ok"] and readback["stdout"]=="active"
    return {**attempted,"ok":active,"command_results":results,"first_missing_signal":None if active else f"console-restart-{degree}-active-readback-failed"}


def main(argv=None):
    if argv:
        print(json.dumps({"ok": False, "first_missing_signal": "agathodaimon-console-restart-arguments-invalid",
                          "mutation_performed": False}))
        return 2
    try:
        degree = _envelope.read_fields("degree", quiet_on_tty=True).payload.get("degree")
    except (_envelope.EnvelopeError, UnicodeError, RecursionError):
        degree = None
    if degree is not None and not isinstance(degree, str):
        degree = "<multiple-degrees>"
    receipt=restart(degree); print(json.dumps(receipt,sort_keys=True)); return 0 if receipt["ok"] else 1


if __name__=="__main__": raise SystemExit(main())
