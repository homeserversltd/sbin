"""NAS scratch paths, drive guard, command execution and refusal receipts."""
from __future__ import annotations

import functools
import os
import re
import signal
import stat
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, cast, NoReturn, Sequence

from agathodaimon._nidus.lock import acquire_fd, acquire_range_fd, LockUnavailable
from agathodaimon._nidus.path import runtime_root as nidus_runtime_root
from agathodaimon._nidus.run import popen as nidus_popen
from agathodaimon._nidus.unit import systemctl as nidus_systemctl

MAX_INPUT = 65536
SYSTEMCTL = "/usr/bin/systemctl"
_DRIVE_LOCK_WAIT = 15.0
_DRIVE_LOCK_RETRY = 0.1

_SAFE_STEP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")


class Refusal(Exception):
    """Secret-free, stable refusal compatible with the NAS setup band."""

    def __init__(self, signal_name: str, step: str, return_code: int | None = None,
                 receipt: dict[str, Any] | None = None):
        super().__init__(signal_name)
        self.signal_name = signal_name
        self.step = step
        self.return_code = return_code
        self.receipt = receipt


def _scratch_root() -> Path | None:
    try:
        selected = nidus_runtime_root()
        if selected == Path("/"):
            return None
        root = selected.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        raise Refusal("agathodaimon-nas-scratch-root-invalid", "scratch-root") from None
    if root == Path("/") or not root.is_absolute():
        raise Refusal("agathodaimon-nas-scratch-root-invalid", "scratch-root")
    try:
        metadata = os.stat(root)
    except FileNotFoundError:
        return root
    except OSError:
        raise Refusal("agathodaimon-nas-scratch-root-unreadable", "scratch-root") from None
    if not stat.S_ISDIR(metadata.st_mode):
        raise Refusal("agathodaimon-nas-scratch-root-invalid", "scratch-root")
    return root


def _assert_inside_scratch(path: Path, root: Path) -> None:
    """Reject any existing symlink traversal that leaves the declared root."""
    try:
        resolved = path.resolve(strict=False)
        resolved.relative_to(root)
    except (OSError, RuntimeError, ValueError):
        raise Refusal("agathodaimon-nas-scratch-path-escape", "scratch-path") from None


def runtime_path(path: str | os.PathLike[str]) -> Path:
    """Map an absolute appliance path into scratch, rejecting escaping links."""
    text = os.fspath(path)
    if (not isinstance(text, str) or not text.startswith("/") or text.startswith("//")
            or "\x00" in text or os.path.normpath(text) != text
            or any(part in {".", ".."} for part in text.split("/") if part)):
        raise Refusal("agathodaimon-nas-runtime-path-invalid", "runtime-path")
    root = _scratch_root()
    if root is None:
        return Path(text)
    mapped = root.joinpath(*Path(text).parts[1:])
    _assert_inside_scratch(mapped, root)
    return mapped


_drive_mutex = threading.RLock()
_drive_depth = 0
_drive_fd: int | None = None


def sync_lock_path() -> Path:
    """The legacy and current sync tools share this inode on a real body."""
    root = _scratch_root()
    if root is not None:
        override = os.environ.get("CADUCEUS_NAS_LOCK")
        if override:
            candidate = Path(override)
            if not candidate.is_absolute():
                raise Refusal("agathodaimon-nas-sync-lock-invalid", "sync-lock")
            _assert_inside_scratch(candidate, root)
            return candidate
    return runtime_path("/run/homeserver-nas-sync.lock")


@contextmanager
def drive_guard():
    """Exclude sync with a shared flock; serialize drive work with a byte lock.

    Sync takes exclusive flock. A persistent hold and drive operations take a
    shared flock, while the byte-range lock serializes individual mutations and
    release. Nested calls share the same descriptor so close cannot drop the
    process's POSIX locks before the outer transaction and rollback complete.
    """
    global _drive_depth, _drive_fd
    if not _drive_mutex.acquire(blocking=False):
        raise Refusal("agathodaimon-nas-drive-operation-running", "sync-lock")
    try:
        if _drive_depth:
            _drive_depth += 1
            try:
                yield
            finally:
                _drive_depth -= 1
            return
        fd = None
        try:
            fd = os.open(sync_lock_path(), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
                raise OSError("unsafe lock file")
            try:
                acquire_fd(fd, shared=True, blocking=False)
            except LockUnavailable:
                raise Refusal("sync-hold-refused-running", "sync-lock") from None
            deadline = time.monotonic() + _DRIVE_LOCK_WAIT
            while time.monotonic() < deadline:
                try:
                    acquire_range_fd(fd, length=1, blocking=False)
                    break
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining > 0:
                        time.sleep(min(_DRIVE_LOCK_RETRY, remaining))
            else:
                raise Refusal("agathodaimon-nas-drive-operation-running", "sync-lock")
        except (OSError, Refusal) as error:
            if fd is not None:
                os.close(fd)
            if isinstance(error, Refusal):
                raise
            raise Refusal("agathodaimon-nas-sync-lock-unavailable", "sync-lock") from None
        _drive_fd = fd
        _drive_depth = 1
        try:
            yield
        finally:
            _drive_depth = 0
            _drive_fd = None
            os.close(fd)
    finally:
        _drive_mutex.release()


def guarded_drive(function):
    @functools.wraps(function)
    def guarded(*args, **kwargs):
        with drive_guard():
            return function(*args, **kwargs)
    return guarded


def command_argv(argv: Sequence[str]) -> list[str]:
    """Resolve every invoked program through the scratch bin with no live fallback."""
    if not argv or not isinstance(argv[0], str) or not argv[0]:
        raise Refusal("agathodaimon-nas-command-invalid", "command")
    values = list(argv)
    root = _scratch_root()
    if root is None:
        return values
    basename = os.path.basename(values[0])
    if basename in {"", ".", ".."} or "/" in basename or "\x00" in basename:
        raise Refusal("agathodaimon-nas-command-invalid", "command")
    executable = runtime_path("/bin/" + basename)
    try:
        link_metadata = os.lstat(executable)
        metadata = os.stat(executable)
    except OSError:
        raise Refusal("agathodaimon-nas-command-unavailable", "command") from None
    if (stat.S_ISLNK(link_metadata.st_mode) or not stat.S_ISREG(metadata.st_mode)
            or not os.access(executable, os.X_OK)):
        raise Refusal("agathodaimon-nas-command-unavailable", "command")
    values[0] = str(executable)
    return values


def _safe_step(value: str) -> str:
    return value if _SAFE_STEP.fullmatch(value) else "unknown"


def _record(receipt: dict[str, Any], step: str, ok: bool, **readback: Any) -> None:
    receipt.setdefault("steps", []).append({
        "step": _safe_step(step), "ok": bool(ok), "readback": readback,
    })


def _fail(receipt: dict[str, Any], signal_name: str, step: str,
          return_code: int | None = None, **readback: Any) -> NoReturn:
    _record(receipt, step, False, **readback)
    raise Refusal(signal_name, step, return_code, receipt)


def _require_root(receipt: dict[str, Any], step: str = "root-preflight") -> None:
    uid = os.geteuid()
    if uid != 0:
        _fail(receipt, "agathodaimon-nas-root-required", step, uid=uid)
    _record(receipt, step, True, uid=0)


def _stop_process_group(process: subprocess.Popen[bytes]) -> bool:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            return False
    return True


def _run(argv: Sequence[str], *, input_data: bytes | bytearray | None = None, timeout: float = 60,
         step: str | None = None, suppress_output: bool = False) -> subprocess.CompletedProcess[bytes]:
    """Run through the declared command lane and keep child output internal."""
    command = command_argv(argv)
    command_step = _safe_step(step or os.path.basename(command[0]))
    process: subprocess.Popen[bytes] | None = None
    try:
        process = nidus_popen(
            command,
            stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
            stdout=subprocess.DEVNULL if suppress_output else subprocess.PIPE,
            stderr=subprocess.DEVNULL if suppress_output else subprocess.PIPE,
            start_new_session=True,
        )
        stdout, stderr = process.communicate(input=cast(bytes | None, input_data), timeout=timeout)
        return subprocess.CompletedProcess(command, process.returncode, stdout or b"", stderr or b"")
    except subprocess.TimeoutExpired:
        if process is not None and not _stop_process_group(process):
            raise Refusal("agathodaimon-nas-command-group-unreaped", command_step,
                          process.returncode) from None
        raise Refusal("agathodaimon-nas-command-timeout", command_step,
                      process.returncode if process is not None else None) from None
    except OSError:
        if process is not None and not _stop_process_group(process):
            raise Refusal("agathodaimon-nas-command-group-unreaped", command_step,
                          process.returncode) from None
        raise Refusal("agathodaimon-nas-command-unavailable", command_step) from None


def _systemctl(*args: str, step: str, timeout: float = 60,
               runner: Callable[[Sequence[str]], subprocess.CompletedProcess[bytes]] | None = None,
               ) -> subprocess.CompletedProcess[bytes]:
    # _run keeps the fixed live binary, scratch-only routing, byte streams,
    # and the NAS-specific group teardown and refusal on timeout.
    def invoke(argv: Sequence[str]) -> subprocess.CompletedProcess[Any]:
        command = [SYSTEMCTL, *argv[1:]]
        if runner is not None:
            return runner(command)
        return _run(command, step=step, timeout=timeout)

    # Nidus passes the runner's result through unchanged, including byte streams.
    return cast(subprocess.CompletedProcess[bytes], nidus_systemctl(
        *args, text=False, timeout=timeout, runner=invoke,
    ))


def _decode_output(result: subprocess.CompletedProcess[bytes], step: str) -> str:
    try:
        return result.stdout.decode("utf-8").strip()
    except UnicodeError:
        raise Refusal("agathodaimon-nas-readback-invalid", step, result.returncode) from None
