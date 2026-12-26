"""Lock shared by the network identity, DHCP and DNS writers."""
from contextlib import contextmanager
from functools import wraps
import os
from pathlib import Path

from agathodaimon._nidus.lock import LockUnavailable, held
from agathodaimon._nidus.path import runtime_root


IDENTITY_LOCK = "network-identity-claim"


class IdentityLockUnavailable(LockUnavailable):
    """The network identity lock could not be acquired or released."""


def identity_lock_path(path: str | Path | None = None) -> Path:
    selected = path or os.environ.get("CADUCEUS_IDENTITY_LOCK")
    if not selected:
        selected = runtime_root() / "var" / "lib" / "caduceus" / f"{IDENTITY_LOCK}.lock"
    return Path(selected).resolve()


@contextmanager
def identity_held(path: str | Path | None = None):
    try:
        with held(IDENTITY_LOCK, path=identity_lock_path(path)):
            yield
    except LockUnavailable as error:
        if str(error) != f"lock-unavailable:{IDENTITY_LOCK}":
            raise
        raise IdentityLockUnavailable(f"identity-lock-unavailable:{IDENTITY_LOCK}") from error


def identity_locked(method):
    """Serialize the complete manager operation, including its reads."""
    @wraps(method)
    def wrapped(*args, **kwargs):
        with identity_held():
            return method(*args, **kwargs)
    return wrapped
