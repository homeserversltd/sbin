"""Named household locks shared by composing staff writers."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import fcntl
from functools import wraps
import os
from pathlib import Path
import threading

from agathodaimon._nidus.path import appliance_runtime_path

_guard = threading.Lock()
_locks: dict[str, threading.RLock] = {}
_depth: dict[str, int] = {}
_paths: dict[str, tuple[Path, bool]] = {}
_fds: dict[str, tuple[int, bool]] = {}
IDENTITY_LOCK = "network-identity-claim"
HOUSEHOLD_CONFIG_LOCK = "household-config"


def identity_lock_path(path: str | Path | None = None) -> Path:
    return Path(path or os.environ.get("CADUCEUS_IDENTITY_LOCK") or appliance_runtime_path("identity-lock")).resolve()


class LockUnavailable(OSError):
    """A named lock could not be acquired or released."""


def acquire_fd(fd: int, *, shared: bool = False, blocking: bool = True) -> None:
    """Acquire a borrowed descriptor's lock until released or closed."""
    operation = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    try:
        fcntl.flock(fd, operation | (0 if blocking else fcntl.LOCK_NB))
    except BlockingIOError as exc:
        raise LockUnavailable("lock-unavailable:fd") from exc


def release_fd(fd: int) -> None:
    """Release a lock acquired on a borrowed descriptor."""
    fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def flock_fd(fd: int, *, blocking: bool = True, shared: bool = False) -> Iterator[int]:
    """Lock a borrowed descriptor for the duration of the context."""
    operation = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    try:
        fcntl.flock(fd, operation | (0 if blocking else fcntl.LOCK_NB))
    except OSError as exc:
        raise LockUnavailable("lock-unavailable:fd") from exc
    try:
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass


class IdentityLockUnavailable(LockUnavailable):
    """The named household lock could not be acquired or released."""


class HouseholdConfigLockUnavailable(LockUnavailable):
    """The household config directory lock could not be acquired or released."""


def household_config_lock_path() -> Path:
    return appliance_runtime_path("config").parent


@contextmanager
def household_config_held(*, blocking: bool = True) -> Iterator[None]:
    """Hold the config directory inode, re-entering by name in this thread."""
    with _held(
        HOUSEHOLD_CONFIG_LOCK, household_config_lock_path, directory=True,
        blocking=blocking, shared=False,
        unavailable=HouseholdConfigLockUnavailable("household-config-lock-unavailable"),
    ):
        yield


def identity_locked(method):
    """Serialize the complete manager operation, including its reads."""
    @wraps(method)
    def wrapped(*args, **kwargs):
        with held(IDENTITY_LOCK, path=identity_lock_path()):
            return method(*args, **kwargs)
    return wrapped


def _after_fork() -> None:
    global _guard, _locks, _depth, _paths, _fds
    _guard = threading.Lock()
    _locks = {}
    _depth = {}
    _paths = {}
    _fds = {}


os.register_at_fork(after_in_child=_after_fork)


@contextmanager
def held(
    name: str, *, path: str | Path, blocking: bool = True, shared: bool = False,
) -> Iterator[None]:
    """Hold a lock file, exclusive by default; re-enter without upgrading."""
    with _held(
        name, lambda: Path(path).resolve(), directory=False, blocking=blocking,
        shared=shared, unavailable=IdentityLockUnavailable(f"identity-lock-unavailable:{name}"),
    ):
        yield


@contextmanager
def held_dir(
    name: str, *, path: str | Path, blocking: bool = True, shared: bool = False,
) -> Iterator[int]:
    """Lock an existing directory and yield its borrowed descriptor."""
    # Keep the final component unresolved so O_NOFOLLOW can refuse a symlink.
    with _held(
        name, lambda: Path(path).absolute(), directory=True, blocking=blocking,
        shared=shared, unavailable=LockUnavailable(f"lock-unavailable:{name}"),
    ) as fd:
        yield fd


@contextmanager
def _held(
    name: str,
    locate: Callable[[], Path],
    *,
    directory: bool,
    blocking: bool,
    shared: bool,
    unavailable: LockUnavailable,
) -> Iterator[int]:
    with _guard:
        mutex = _locks.setdefault(name, threading.RLock())
    if not mutex.acquire(blocking=blocking):
        raise unavailable
    try:
        owner_pid = os.getpid()
        try:
            target = locate()
        except Exception:
            if not directory:
                raise
            raise unavailable from None
        lock_path = (target, directory)
        if _depth.get(name, 0):
            if lock_path != _paths[name]:
                raise RuntimeError(f"lock-path-mismatch:{name}")
            fd, outer_shared = _fds[name]
            if outer_shared and not shared:
                # A nested call must not claim an exclusive lock or drop the outer one.
                raise unavailable
            _depth[name] += 1
            try:
                yield fd
            finally:
                if os.getpid() == owner_pid:
                    _depth[name] -= 1
            return
        try:
            if directory:
                fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            else:
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        except OSError:
            raise unavailable from None
        try:
            try:
                if not directory:
                    os.fchmod(fd, 0o600)
                operation = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
                fcntl.flock(fd, operation | (0 if blocking else fcntl.LOCK_NB))
            except OSError:
                raise unavailable from None
            _depth[name] = 1
            _paths[name] = lock_path
            _fds[name] = fd, shared
            try:
                yield fd
            finally:
                if os.getpid() == owner_pid:
                    del _depth[name]
                    del _paths[name]
                    del _fds[name]
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        raise unavailable from None
        finally:
            os.close(fd)
    finally:
        mutex.release()
