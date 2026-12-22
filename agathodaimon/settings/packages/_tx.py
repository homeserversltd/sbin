"""Detached Debian transactions; progress is transient and the journal owns output."""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager

# The transient worker runs under the system Python rather than the staff venv.
_ROOT = Path(__file__).resolve().parents[3]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from agathodaimon._nidus.lock import held, LockUnavailable
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon.settings.packages._spine import validate_package

UNIT = "caduceus-packages-tx.service"
_ENGINE_LOCK = Path("/var/lib/harmonia/engine-run.lock")
_ACTIONS = {"install", "remove", "purge", "autoremove", "repair", "refresh"}


class Refusal(Exception):
    def __init__(self, signal, status="failed", reason=None, hits=None):
        self.signal, self.status = signal, status
        self.reason, self.hits = reason, hits
        super().__init__(signal)


def _run_dir():
    raw = os.environ.get("CADUCEUS_PACKAGES_RUN_DIR", "/run/caduceus")
    path = Path(raw)
    if not path.is_absolute() or ".." in path.parts or "\x00" in raw:
        raise Refusal("packages-run-dir-invalid")
    path = path.resolve()
    if path == Path("/") or any(path == Path(x) or Path(x) in path.parents for x in ("/var/lib", "/var/log")):
        raise Refusal("packages-run-dir-invalid")
    return path


def _read_state():
    try:
        with (_run_dir() / "packages-tx.json").open(encoding="utf-8") as stream:
            state = json.load(stream)
    except FileNotFoundError:
        return None
    if not isinstance(state, dict):
        raise Refusal("packages-state-invalid")
    return state


def _write_state(state):
    directory = _run_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".packages-tx-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(state, stream, separators=(",", ":"))
            stream.write("\n")
        os.replace(tmp, directory / "packages-tx.json")
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def _update(tx_id, **fields):
    state = _read_state()
    if state is None or state.get("tx_id") != tx_id:
        raise Refusal("packages-transaction-state-lost")
    state.update(fields)
    _write_state(state)


def _ctl(*args):
    try:
        return nidus_run(["/usr/bin/systemctl", *args], stdin=subprocess.DEVNULL,
                         timeout=10, kill_group=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refusal("packages-systemd-unavailable") from exc


def _show():
    proc = _ctl("show", UNIT, "--property=LoadState", "--property=ActiveState",
                "--property=SubState", "--property=Result", "--property=ExecMainStatus")
    fields = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    if proc.returncode or not fields.get("LoadState"):
        raise Refusal("packages-systemd-unavailable")
    return fields


def _running(fields):
    return fields.get("ActiveState") in ("activating", "deactivating", "reloading") or (
        fields.get("ActiveState") == "active" and fields.get("SubState") != "exited")


@contextmanager
def _harmonia_lock(*, blocking=False):
    try:
        fd = os.open(_ENGINE_LOCK, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except FileNotFoundError:
        fd = None
    except OSError as exc:
        raise Refusal("harmonia-lock-unavailable") from exc
    try:
        if fd is not None:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Refusal("harmonia-lock-unavailable")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError as exc:
                raise Refusal("harmonia-update-in-progress", "busy") from exc
        service = _ctl("is-active", "harmonia.service")
        status = service.stdout.strip()
        if status in ("active", "activating", "deactivating", "reloading"):
            raise Refusal("harmonia-update-in-progress", "busy")
        if not ((service.returncode == 3 and status in ("inactive", "failed", "unknown"))
                or (service.returncode == 4 and status == "unknown")):
            raise Refusal("harmonia-status-unavailable")
        yield
    finally:
        if fd is not None:
            os.close(fd)


def _reply(action, packages, status, signal="none", tx_id=None, reason=None, hits=None):
    return {"ok": status == "started", "status": status, "tx_id": tx_id,
            "unit": UNIT if tx_id else None, "action": action, "packages": packages,
            "blocked_reason": reason, "protected_hits": hits or [],
            "firstMissingSignal": signal, "mutationPerformed": status == "started"}


def _validate(action, packages, recommends):
    if not isinstance(action, str) or action not in _ACTIONS:
        raise Refusal("invalid-action", "refused")
    if not isinstance(packages, list) or type(recommends) is not bool:
        raise Refusal("invalid-package-request", "refused")
    try:
        for package in packages:
            validate_package(package)
    except ValueError as exc:
        raise Refusal("invalid-package-name", "refused") from exc
    if action in ("install", "remove", "purge") and not packages:
        raise Refusal("packages-required", "refused")
    if action == "refresh" and packages:
        raise Refusal("invalid-package-request", "refused")


def _simulate(action, packages, recommends):
    if action == "refresh":
        if shutil.which("apt-get") is None:
            raise Refusal("apt-not-available")
        return None
    from agathodaimon.settings.packages._apt import simulate
    plan = simulate(action, packages, recommends)
    if (plan.get("ok") is not True or plan.get("blocked") is not False
            or not isinstance(plan.get("plan"), dict)
            or plan["plan"].get("broken_count") != 0):
        signal = plan.get("firstMissingSignal") or "apt-simulation-broken"
        raise Refusal(signal if signal != "none" else "apt-simulation-broken", "refused",
                      plan.get("blocked_reason"), plan.get("protected_hits"))
    return plan


def start(action, packages, install_recommends=True):
    safe_packages = packages if isinstance(packages, list) and all(isinstance(p, str) for p in packages) else []
    try:
        _validate(action, packages, install_recommends)
        run_dir = _run_dir()
        with held("packages-tx", path=run_dir / "packages-tx.lock", blocking=False):
            with _harmonia_lock():
                unit = _show()
                if _running(unit):
                    raise Refusal("package-transaction-busy", "busy")
                if unit.get("LoadState") != "not-found":
                    if _ctl("stop", UNIT).returncode:
                        raise Refusal("package-previous-unit-release-failed")
                    if _show().get("LoadState") != "not-found":
                        if _ctl("reset-failed", UNIT).returncode:
                            raise Refusal("package-previous-unit-release-failed")
                    if _show().get("LoadState") != "not-found":
                        raise Refusal("package-previous-unit-release-failed")
                _simulate(action, packages, install_recommends)
                tx_id = os.urandom(16).hex()
                state = {"state": "running", "tx_id": tx_id, "action": action,
                         "packages": packages, "phase": "starting", "percent": 0.0,
                         "current_package": None, "detail": None, "error": None, "exit_code": None}
                _write_state(state)
                cmd = ["/usr/bin/systemd-run", "--quiet", "--unit=" + UNIT,
                       "--property=Type=exec", "--property=RemainAfterExit=yes"]
                if "CADUCEUS_PACKAGES_RUN_DIR" in os.environ:
                    cmd.append("--setenv=CADUCEUS_PACKAGES_RUN_DIR=" + str(run_dir))
                cmd += ["--", "/usr/bin/python3", str(Path(__file__).resolve()), "--worker", tx_id,
                        action, "1" if install_recommends else "0", *packages]
                try:
                    launched = nidus_run(cmd, stdin=subprocess.DEVNULL, timeout=30, kill_group=True)
                except (OSError, subprocess.SubprocessError):
                    launched = None
                if launched is None or launched.returncode:
                    _update(tx_id, state="failed", error="package-launch-failed")
                    return _reply(action, safe_packages, "failed", "package-launch-failed", tx_id)
                return _reply(action, safe_packages, "started", tx_id=tx_id)
    except LockUnavailable:
        return _reply(action, safe_packages, "busy", "package-transaction-busy")
    except Refusal as exc:
        return _reply(action, safe_packages, exc.status, exc.signal,
                      reason=exc.reason if exc.reason is not None else exc.signal, hits=exc.hits)
    except (OSError, ValueError, subprocess.SubprocessError):
        return _reply(action, safe_packages, "failed", "package-transaction-unavailable")


def _environment():
    env = os.environ.copy()
    env.update(LC_ALL="C.UTF-8", DEBIAN_FRONTEND="noninteractive", DEBIAN_PRIORITY="critical",
               UCF_FORCE_CONFFOLD="1", APT_LISTCHANGES_FRONTEND="none", APT_LISTBUGS_FRONTEND="none",
               NEEDRESTART_MODE="l")
    return env


def _progress(tx_id, line):
    parts = line.rstrip("\n").split(":", 3)
    if len(parts) < 4 or parts[0] not in ("dlstatus", "pmstatus", "pmerror"):
        return
    try:
        percent = max(0.0, min(100.0, float(parts[2].strip())))
    except ValueError:
        percent = None
    detail = parts[3].strip()[:1024]
    fields = {"phase": "downloading" if parts[0] == "dlstatus" else "applying",
              "current_package": parts[1].strip(), "detail": detail}
    if percent is not None:
        fields["percent"] = percent
    if parts[0] == "pmerror":
        fields["error"] = detail
    _update(tx_id, **fields)


def _run_apt(tx_id, action, packages, recommends):
    read_fd, write_fd = os.pipe()
    options = ["-o", "DPkg::Lock::Timeout=15", "-o", "Dpkg::Options::=--force-confdef",
               "-o", "Dpkg::Options::=--force-confold", "-o", "APT::Status-Fd=" + str(write_fd)]
    if action != "refresh":
        options += ["-o", "APT::Install-Recommends=" + ("true" if recommends else "false")]
    if action == "install":
        args = ["-y", "--install-recommends" if recommends else "--no-install-recommends", "--no-remove", "install", *packages]
    elif action in ("remove", "purge", "autoremove"):
        args = ["-y", action, *packages]
    elif action == "repair":
        args = ["-y", "-f", "--no-remove", "install"]
    else:
        args = ["update", "--allow-releaseinfo-change"]
    prefix = ["/usr/bin/systemd-inhibit", "--what=shutdown:sleep", "--mode=block",
              "--who=HOMESERVER Package Manager", "--why=Applying Debian package transaction", "--"]
    try:
        child = subprocess.Popen(prefix + ["/usr/bin/apt-get", *options, *args],
                                 stdin=subprocess.DEVNULL, stdout=None, stderr=None,
                                 env=_environment(), pass_fds=(write_fd,))
        os.close(write_fd)
        write_fd = -1
        with os.fdopen(read_fd, "r", encoding="utf-8", errors="replace") as stream:
            read_fd = -1
            for line in stream:
                _progress(tx_id, line)
        return child.wait()
    finally:
        for fd in (read_fd, write_fd):
            if fd >= 0:
                os.close(fd)


def _worker(tx_id, action, recommends, packages):
    try:
        _validate(action, packages, recommends)
        state = _read_state()
        if not state or state.get("tx_id") != tx_id or state.get("action") != action or state.get("packages") != packages:
            raise Refusal("packages-transaction-state-lost")
        # The launching process releases this lock after systemd accepts the unit.
        with _harmonia_lock(blocking=True):
            _simulate(action, packages, recommends)
            if action == "repair":
                prefix = ["/usr/bin/systemd-inhibit", "--what=shutdown:sleep", "--mode=block",
                          "--who=HOMESERVER Package Manager", "--why=Applying Debian package transaction", "--"]
                proc = subprocess.run(prefix + ["/usr/bin/dpkg", "--force-confdef", "--force-confold", "--configure", "-a"],
                                      stdin=subprocess.DEVNULL, env=_environment(), check=False)
                if proc.returncode:
                    _update(tx_id, state="failed", exit_code=proc.returncode, error="dpkg-configure-failed")
                    return proc.returncode
                # Configuration can change the solver's input; guard again before APT.
                _simulate(action, packages, recommends)
            code = _run_apt(tx_id, action, packages, recommends)
        _update(tx_id, state="succeeded" if code == 0 else "failed", exit_code=code,
                percent=100.0 if code == 0 else (_read_state() or {}).get("percent", 0.0),
                error=None if code == 0 else "apt-transaction-failed")
        return code
    except (Refusal, OSError, ValueError, subprocess.SubprocessError) as exc:
        try:
            _update(tx_id, state="failed", error=exc.signal if isinstance(exc, Refusal) else "package-worker-failed")
        except (Refusal, OSError, ValueError):
            pass
        return 1


def read_status(include_log=False, log_lines=80):
    include_log = include_log if type(include_log) is bool else False
    log_lines = max(0, min(log_lines, 200)) if type(log_lines) is int else 80
    answer = {"ok": True, "active": False, "state": "idle", "tx_id": None, "action": None,
              "packages": [], "phase": None, "percent": None, "current_package": None,
              "detail": None, "exit_code": None, "error": None, "interrupted_dpkg": False,
              "log_tail": [], "firstMissingSignal": "none"}
    try:
        state = _read_state()
        unit = _show()
        running = _running(unit)
        if state is not None:
            for key in ("state", "tx_id", "action", "packages", "phase", "percent", "current_package", "detail", "exit_code", "error"):
                if key in state:
                    answer[key] = state[key]
            if answer["state"] == "running" and not running:
                answer.update(state="failed", error="package-worker-died")
        elif running:
            answer.update(state="failed", error="package-transaction-state-missing")
        answer["active"] = answer["state"] == "running" and running
    except (Refusal, OSError, ValueError):
        answer.update(ok=False, state="failed", firstMissingSignal="packages-status-unavailable")
    if shutil.which("dpkg"):
        try:
            audit = nidus_run(["/usr/bin/dpkg", "--audit"], stdin=subprocess.DEVNULL, timeout=20, kill_group=True)
            if audit.returncode:
                answer.update(ok=False, firstMissingSignal="dpkg-audit-failed")
            else:
                answer["interrupted_dpkg"] = bool(audit.stdout.strip())
                if answer["interrupted_dpkg"]:
                    answer.update(ok=False, firstMissingSignal="dpkg-interrupted")
        except (OSError, subprocess.SubprocessError):
            answer.update(ok=False, firstMissingSignal="dpkg-audit-failed")
    if include_log or answer["state"] == "failed":
        try:
            journal = nidus_run(["/usr/bin/journalctl", "-u", UNIT, "-n", str(log_lines), "--no-pager", "-o", "cat"],
                                stdin=subprocess.DEVNULL, timeout=15, kill_group=True)
            answer["log_tail"] = journal.stdout.splitlines()[-log_lines:] if log_lines else []
            if journal.returncode:
                answer.update(ok=False, firstMissingSignal="package-journal-unavailable")
        except (OSError, subprocess.SubprocessError):
            answer.update(ok=False, firstMissingSignal="package-journal-unavailable")
    return answer


if __name__ == "__main__":
    if len(sys.argv) < 5 or sys.argv[1] != "--worker" or not re.fullmatch(r"[a-f0-9]{32}", sys.argv[2]) or sys.argv[4] not in ("0", "1"):
        raise SystemExit(2)
    raise SystemExit(_worker(sys.argv[2], sys.argv[3], sys.argv[4] == "1", sys.argv[5:]))
