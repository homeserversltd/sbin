"""Runtime paths, cancellable commands, and safe file access."""
from __future__ import annotations

import os
import re
import secrets
import signal
import stat
import subprocess
import time
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from agathodaimon._nidus.path import appliance_runtime_path, runtime_root as nidus_runtime_root
from agathodaimon._nidus.write import atomic_replace_at

MAX_INPUT = 65536
VPN_NAMESPACE = "vpn"
HOST_VETH = "veth0"
NS_VETH = "veth1"
HOST_ADDRESS = "192.168.2.1/24"
NS_ADDRESS = "192.168.2.2/24"
NS_GATEWAY = "192.168.2.1"
NS_ADDRESS_ONLY = "192.168.2.2"
DNS_PATH = "/etc/netns/vpn/resolv.conf"
HOLD_UNIT = "hold-port-forward@{}.service"
NATIVE_UNIT = "transmissionVPN.service"
STATE_DIR = "/run/agathodaimon/transmission"
TRIP_MARKER = f"{STATE_DIR}/tripped"
IP = "/usr/sbin/ip"
SYSCTL = "/usr/sbin/sysctl"
NFT = "/usr/sbin/nft"
_CURL_REAP_RESERVE = 0.25
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")


class TransmissionError(Exception):
    def __init__(self, signal_name: str, step: str, detail: Mapping[str, Any] | None = None):
        super().__init__(signal_name)
        self.signal_name = signal_name
        self.step = step
        self.detail = dict(detail or {})


_reconnect_stopped: ContextVar[Callable[[], bool] | None] = ContextVar("reconnect_stopped", default=None)
_reconnect_ready_deadline: ContextVar[float | None] = ContextVar("reconnect_ready_deadline", default=None)
_reconnect_run_files: ContextVar[dict[str, tuple[int, int]] | None] = ContextVar("reconnect_run_files", default=None)


@contextmanager
def reconnect_cancellation(stopped: Callable[[], bool]) -> Iterator[None]:
    token = _reconnect_stopped.set(stopped)
    try:
        yield
    finally:
        _reconnect_stopped.reset(token)


def check_reconnect_stop() -> None:
    stopped = _reconnect_stopped.get()
    if stopped is not None and stopped():
        raise TransmissionError("transmission-vpn-reconnect-stopped", "vpn-reconnect")


@contextmanager
def reconnect_readiness(timeout: float) -> Iterator[None]:
    """Share the tunnel's readiness budget with its synchronous ip probes."""
    deadline = time.monotonic() + timeout
    token = _reconnect_ready_deadline.set(deadline)
    try:
        check_reconnect_stop()
        yield
        check_reconnect_stop()
        if time.monotonic() >= deadline:
            raise TransmissionError("transmission-vpn-tunnel-not-ready", "vpn-tunnel")
    finally:
        _reconnect_ready_deadline.reset(token)


@contextmanager
def reconnect_launch() -> Iterator[None]:
    """Keep custody if the synchronous backend cannot return a tunnel handle."""
    children = Path("/proc/thread-self/children")
    before = set(children.read_text().split())
    run_files: dict[str, tuple[int, int]] = {}
    token = _reconnect_run_files.set(run_files)
    try:
        yield
    except Exception:
        # The backend signals its child on failure. Wait for only children
        # created by this thread during the launch, not unrelated workers.
        clean = True
        try:
            pending = {int(pid) for pid in set(children.read_text().split()) - before}
            deadline = time.monotonic() + 3.0
            while pending:
                for pid in tuple(pending):
                    try:
                        if os.waitpid(pid, os.WNOHANG)[0] == 0:
                            continue
                    except ChildProcessError:
                        pass
                    pending.remove(pid)
                if not pending:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    clean = False
                    break
                time.sleep(min(0.02, remaining))
        except (OSError, ValueError):
            clean = False
        for path, identity in run_files.items():
            try:
                if not safe_unlink(path, identity):
                    clean = False
            except OSError:
                clean = False
        if not clean:
            raise TransmissionError("transmission-vpn-reconnect-cleanup-failed", "vpn-reconnect") from None
        raise
    finally:
        _reconnect_run_files.reset(token)


def _config_coordinate() -> str:
    # Keep the appliance coordinate in receipts; read_regular pins it inside
    # its selected root itself rather than mapping a rooted path twice.
    try:
        return str(Path("/") / appliance_runtime_path("config").relative_to(nidus_runtime_root()))
    except ValueError:
        raise TransmissionError("transmission-scratch-root-invalid", "scratch-root") from None


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _scratch_root() -> Path | None:
    raw = os.environ.get("AGATHODAIMON_SCRATCH_ROOT")
    if raw is None:
        return None
    if (not raw or not os.path.isabs(raw) or raw == "/" or "\x00" in raw
            or any(part in {".", ".."} for part in raw.split("/") if part)):
        raise TransmissionError("transmission-scratch-root-invalid", "scratch-root")
    root = Path(raw)
    try:
        resolved = root.resolve(strict=False)
        resolved.relative_to(root.resolve(strict=False))
        info = os.stat(root)
    except FileNotFoundError:
        return root
    except (OSError, RuntimeError, ValueError):
        raise TransmissionError("transmission-scratch-root-invalid", "scratch-root") from None
    if not stat.S_ISDIR(info.st_mode):
        raise TransmissionError("transmission-scratch-root-invalid", "scratch-root")
    return resolved


def runtime_path(path: str) -> Path:
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or "\x00" in path or os.path.normpath(path) != path
            or any(part in {".", ".."} for part in path.split("/") if part)):
        raise TransmissionError("transmission-runtime-path-invalid", "runtime-path")
    root = _scratch_root()
    if root is None:
        return Path(path)
    mapped = root.joinpath(*Path(path).parts[1:])
    try:
        mapped.resolve(strict=False).relative_to(root)
    except (OSError, RuntimeError, ValueError):
        raise TransmissionError("transmission-scratch-path-escape", "runtime-path") from None
    return mapped


def command_argv(argv: list[str] | tuple[str, ...]) -> list[str]:
    if not argv or not isinstance(argv[0], str) or not argv[0]:
        raise TransmissionError("transmission-command-invalid", "command")
    values = list(argv)
    root = _scratch_root()
    if root is None:
        return values
    executable_indexes = [0]
    # ip netns exec starts another binary; resolve each nested executable in
    # the same fake root without changing the production argv.
    if (len(values) >= 5 and os.path.basename(values[0]) == "ip"
            and values[1:3] == ["netns", "exec"]):
        executable_indexes.append(4)
        wrapper = os.path.basename(values[4])
        if wrapper in {"runuser", "setpriv"}:
            try:
                separator = values.index("--", 5)
            except ValueError:
                raise TransmissionError("transmission-command-invalid", "command") from None
            if separator + 1 >= len(values):
                raise TransmissionError("transmission-command-invalid", "command")
            executable_indexes.append(separator + 1)
    for index in executable_indexes:
        basename = os.path.basename(values[index])
        if basename in {"", ".", ".."} or "\x00" in basename:
            raise TransmissionError("transmission-command-invalid", "command")
        executable = root / "bin" / basename
        try:
            before = os.lstat(executable)
            after = os.stat(executable)
        except OSError:
            raise TransmissionError("transmission-command-unavailable", "command") from None
        if (stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(after.st_mode)
                or not os.access(executable, os.X_OK)):
            raise TransmissionError("transmission-command-unavailable", "command")
        values[index] = str(executable)
    return values


def run(argv: list[str] | tuple[str, ...], *, input_data: bytes | None = None,
        timeout: float = 45, step: str = "command",
        capture_stderr: bool = False,
        deadline: float | None = None) -> subprocess.CompletedProcess[bytes]:
    ready_deadline = _reconnect_ready_deadline.get()
    if ready_deadline is not None:
        check_reconnect_stop()
        if ready_deadline - time.monotonic() <= _CURL_REAP_RESERVE:
            raise TransmissionError("transmission-vpn-tunnel-not-ready", "vpn-tunnel")
        deadline = ready_deadline if deadline is None else min(deadline, ready_deadline)
    values = command_argv(argv)
    env = None
    root = _scratch_root()
    if root is not None:
        env = os.environ.copy()
        env["PATH"] = str(root / "bin")
    process: subprocess.Popen[bytes] | None = None
    try:
        process = subprocess.Popen(
            values,
            stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if capture_stderr else subprocess.DEVNULL,
            env=env,
            close_fds=True,
            start_new_session=True,
        )
        communicate_timeout = timeout
        if deadline is not None:
            communicate_timeout = min(timeout, deadline - time.monotonic() - _CURL_REAP_RESERVE)
            if communicate_timeout <= 0:
                raise subprocess.TimeoutExpired(values, communicate_timeout)
        stdout, stderr = process.communicate(input=input_data, timeout=communicate_timeout)
        return subprocess.CompletedProcess(values, process.returncode, stdout or b"", stderr or b"")
    except subprocess.TimeoutExpired:
        if process is not None:
            if deadline is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                reap_timeout = min(_CURL_REAP_RESERVE, max(0.0, deadline - time.monotonic()))
                try:
                    process.communicate(timeout=reap_timeout)
                except subprocess.TimeoutExpired:
                    process.poll()
            else:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.communicate(timeout=2)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.communicate(timeout=3)
                    except (ProcessLookupError, subprocess.TimeoutExpired):
                        pass
        raise TransmissionError("transmission-command-timeout", step) from None
    except OSError:
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.communicate(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass
        raise TransmissionError("transmission-command-unavailable", step) from None


def _open_absolute_dir(path: str, *, create: bool = False, trusted: bool = False) -> int:
    parts = Path(path).parts
    if not parts or parts[0] != "/" or any(part in {".", ".."} for part in parts):
        raise OSError("unsafe-directory")
    root = _scratch_root()
    mapped = runtime_path(path)
    if root is None:
        base = "/"
        tail = parts[1:]
    else:
        base = str(root)
        tail = Path(mapped).relative_to(root).parts
        if create:
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    def require_trusted(fd: int) -> None:
        if trusted:
            info = os.fstat(fd)
            if info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                raise OSError("unsafe-directory")

    fd = os.open(base, flags)
    try:
        require_trusted(fd)
        for part in tail:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                with suppress(FileExistsError):
                    os.mkdir(part, 0o755, dir_fd=fd)
                child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            require_trusted(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_regular(path: str, maximum: int = 1024 * 1024) -> tuple[bytes, os.stat_result]:
    parent = str(Path(path).parent)
    name = Path(path).name
    fd = _open_absolute_dir(parent)
    file_fd = None
    try:
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or before.st_size > maximum:
            raise OSError("not-bounded-regular-file")
        file_fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                          | getattr(os, "O_CLOEXEC", 0) | os.O_NONBLOCK, dir_fd=fd)
        opened = os.fstat(file_fd)
        after = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
                or not stat.S_ISREG(opened.st_mode) or opened.st_size > maximum):
            raise OSError("file-raced-or-invalid")
        chunks: list[bytes] = []
        size = 0
        while size <= maximum:
            chunk = os.read(file_fd, min(65536, maximum + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > maximum:
            raise OSError("file-too-large")
        return b"".join(chunks), opened
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(fd)


@contextmanager
def _replacement_stage(parent_fd: int, name: str) -> Iterator[int]:
    """Private, fd-pinned stage for callers that must inspect the inode before placing it."""
    stage = f".{name}.{secrets.token_hex(12)}.tmp"
    os.mkdir(stage, 0o700, dir_fd=parent_fd)
    fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise OSError("unsafe-replacement-stage")
        try:
            yield fd
        finally:
            with suppress(OSError):
                os.unlink(name, dir_fd=fd)
            with suppress(OSError):
                current = os.stat(stage, dir_fd=parent_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino):
                    os.rmdir(stage, dir_fd=parent_fd)
    finally:
        os.close(fd)


def write_atomic(path: str, data: bytes, mode: int = 0o600) -> tuple[int, int]:
    runtime_path(path)
    parent_path = str(Path(path).parent)
    parent_fd = _open_absolute_dir(parent_path, create=True)
    name = Path(path).name
    try:
        owner = (0, 0) if _scratch_root() is None and os.geteuid() == 0 else None
        with _replacement_stage(parent_fd, name) as stage_fd:
            atomic_replace_at(stage_fd, name, data, mode, owner)
            identity = os.stat(name, dir_fd=stage_fd, follow_symlinks=False)
            # safe_unlink consumes this inode identity, not an observation of
            # whichever file happens to occupy the live name after placement.
            check_reconnect_stop()
            os.rename(name, name, src_dir_fd=stage_fd, dst_dir_fd=parent_fd)
            run_files = _reconnect_run_files.get()
            if (run_files is not None and parent_path == f"{STATE_DIR}/pia"
                    and _OPENVPN_RUN_FILE.fullmatch(name)):
                run_files[path] = (identity.st_dev, identity.st_ino)
        os.fsync(parent_fd)
        return identity.st_dev, identity.st_ino
    finally:
        os.close(parent_fd)


def safe_unlink(path: str, identity: tuple[int, int] | None = None) -> bool:
    parent_fd = _open_absolute_dir(str(Path(path).parent))
    name = Path(path).name
    try:
        try:
            info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return True
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            return False
        if identity is not None and (info.st_dev, info.st_ino) != identity:
            return False
        os.unlink(name, dir_fd=parent_fd)
        return True
    except OSError:
        return False
    finally:
        os.close(parent_fd)


# OpenVPN config/auth basenames and their write_atomic staging files, not endpoint.json.
_OPENVPN_RUN_NAME = r"openvpn-(?:auth-[0-9]+-[0-9a-f]{24}|[0-9]+-[0-9a-f]{24}\.conf)"
_OPENVPN_RUN_FILE = re.compile(
    rf"(?:{_OPENVPN_RUN_NAME}|\.{_OPENVPN_RUN_NAME}\.[0-9]+\.[0-9a-f]{{16}}\.tmp)"
)
