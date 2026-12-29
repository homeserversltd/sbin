"""Compatibility bindings for the shared network identity lock."""
from agathodaimon.lib.identity_lock import (
    IDENTITY_LOCK as IDENTITY_LOCK,
    IdentityLockUnavailable as IdentityLockUnavailable,
    identity_held as identity_held,
    identity_lock_path as identity_lock_path,
    identity_locked as identity_locked,
)
