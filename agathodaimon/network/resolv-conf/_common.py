"""Observe or restore the elected HomeServer resolver, under one lock."""
import os
import re
import stat

from agathodaimon import _envelope
from agathodaimon._nidus.lock import held_dir
from agathodaimon._nidus.path import runtime_root
from agathodaimon._nidus.receipt import emit
from agathodaimon._nidus.run import run
from agathodaimon._nidus.write import atomic_replace_at
from agathodaimon._nidus.receipt_fields import nullable_signal

_NAME = "resolv.conf"
_CANONICAL = b"search home.arpa\nnameserver 127.0.0.1\n"
_LIMIT = 1024 * 1024
_ENVELOPE_SIGNALS = {"invalid JSON", "JSON object required", "foreign envelope schema",
                     "missing envelope kernel keys: timestamp"}


class ResolverFailure(RuntimeError):
    pass


def _read(dir_fd):
    try:
        fd = os.open(_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("not a regular file")
            data = handle.read(_LIMIT + 1)
            if len(data) > _LIMIT:
                raise ValueError("resolver exceeds read limit")
            return data, info
    except (OSError, ValueError) as exc:
        raise ResolverFailure("resolv-conf-read-failed") from exc


def _attributes(path, info):
    try:
        result = run(["lsattr", "-d", "--", str(path)], timeout=5, encoding="ascii")
        flags = re.fullmatch(r"([a-zA-Z-]+)[ \t]+(.+)\n?", result.stdout)
        named = path.lstat()
        if (result.returncode or not flags or flags[2] != str(path)
                or (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino)):
            raise ValueError("invalid attributes or replaced resolver")
        return "i" in flags[1]
    except Exception as exc:
        raise ResolverFailure("resolv-conf-attr-read-failed") from exc


def _set_immutable(path, value):
    result = run(["chattr", "+i" if value else "-i", "--", str(path)], timeout=5)
    if result.returncode:
        raise OSError("chattr failed")


def _replace(dir_fd, data, info):
    atomic_replace_at(dir_fd, _NAME, data, stat.S_IMODE(info.st_mode),
                      (info.st_uid, info.st_gid), fsync_dir=True)


def _current(data, immutable):
    return data == _CANONICAL and immutable


def _step(steps, name, operation, *args):
    row = {"step": name, "outcome": "failed"}
    steps.append(row)
    result = operation(*args)
    row["outcome"] = "ok"
    return result


def _restore(dir_fd, path, before, info, immutable, note_mutation):
    try:
        data, current_info = _read(dir_fd)
    except ResolverFailure as exc:
        if not isinstance(exc.__cause__, FileNotFoundError):
            raise
        data, sealed = None, False
    else:
        try:
            sealed = _attributes(path, current_info)
        except ResolverFailure:
            sealed = None  # The read fault must not prevent compensation.
    if data != before or (sealed is not None and sealed != immutable):
        note_mutation()
    if data != before:
        if sealed is not False:
            _set_immutable(path, False)
        _replace(dir_fd, before, info)
        sealed = False
    if sealed is not immutable:
        _set_immutable(path, immutable)
    data, current_info = _read(dir_fd)
    if data != before or _attributes(path, current_info) is not immutable:
        raise ResolverFailure("resolv-conf-restore-failed")


def _act(converge, answer):
    path = runtime_root() / "etc" / _NAME
    steps = answer["attempt"]["steps"]

    def note_mutation():
        answer["mutation_performed"] = True

    with held_dir("homeserver-resolv-conf", path=path.parent, shared=not converge) as dir_fd:
        before, info = _read(dir_fd)
        immutable = _attributes(path, info)
        answer["immutable"] = immutable
        answer["observed"] = {"before": {"canonical": before == _CANONICAL,
                                         "immutable": immutable}}
        if _current(before, immutable):
            return "none"
        if not converge:
            return "resolv-conf-drifted"

        answer["attempt"]["attempted"] = True
        signal = "resolv-conf-unlock-failed"
        try:
            if immutable:
                _step(steps, "unlock", _set_immutable, path, False)
                note_mutation()
            if before != _CANONICAL:
                signal = "resolv-conf-write-failed"
                _step(steps, "write", _replace, dir_fd, _CANONICAL, info)
                note_mutation()
            signal = "resolv-conf-seal-failed"
            _step(steps, "seal", _set_immutable, path, True)
            note_mutation()
            signal = "resolv-conf-readback-mismatch"
            data, after_info = _read(dir_fd)
            sealed = _attributes(path, after_info)
            answer["observed"]["readback"] = {"canonical": data == _CANONICAL,
                                              "immutable": sealed}
            if not _current(data, sealed):
                raise ResolverFailure(signal)
        except Exception:
            try:
                _step(steps, "restore", _restore, dir_fd, path, before, info, immutable, note_mutation)
            except Exception:
                answer.pop("immutable", None)  # The final seal is not known.
                return "resolv-conf-restore-failed"
            return signal

        answer.update(immutable=True, changed=True)
        return "none"


def main_for(*, converge):
    request = None
    answer = {"changed": False, "mutation_performed": False, "observed": None,
              "could_change_to": {"target": "sealed HomeServer loopback resolver"},
              "attempt": {"attempted": False, "steps": []}}
    try:
        request = _envelope.read_fields(quiet_on_tty=True)
        signal = _act(converge, answer)
    except _envelope.EnvelopeError as exc:
        signal = str(exc) if str(exc) in _ENVELOPE_SIGNALS else "agathodaimon-stop-raised"
    except ResolverFailure as exc:
        signal = str(exc)
    except (OSError, ValueError):
        signal = "resolv-conf-read-failed"
    current = signal == "none"
    drifted = not converge and signal == "resolv-conf-drifted"
    ok = current or drifted
    outcome = "current" if current else "drifted" if drifted else "failed"
    answer.update(ok=ok, outcome=outcome, first_missing_signal=nullable_signal(signal),
                  final_receipt={"ok": ok, "first_missing_signal": nullable_signal(signal)})
    return emit(_envelope.attach(answer, request) if request is not None else answer)