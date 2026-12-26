"""Shared fixed-NAS runtime for the open, attach, and detach staff bands.

Production identity comes from the kernel, sysfs, cryptsetup, mountinfo,
and findmnt.  An explicitly selected AGATHODAIMON_SCRATCH_ROOT projects
those same coordinates into an isolated tree.  Scratch fixtures may provide
/dev/.agathodaimon-stat.json with ``devices`` and ``paths`` mappings from
logical absolute paths to ``major:minor`` identities; the stand-in at each
mapped path must still exist.  This metadata is never consulted live.
"""
from __future__ import annotations

# Preserve the historical namespace, including imported helpers.
import functools
import json
import os
import re
import signal
import stat
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, NoReturn, Sequence, cast

from agathodaimon._nidus.lock import LockUnavailable, acquire_fd, acquire_range_fd
from agathodaimon._nidus.run import popen as nidus_popen
from agathodaimon._nidus.unit import systemctl as nidus_systemctl
from agathodaimon.lib.keyman_export.index import (
    EXPORT_LOCK_TIMEOUT,
    MISSING_KEY,
    KeymanExportError,
    export_key,
)

from . import _runtime_core
from ._runtime_core import (
    _assert_inside_scratch,
    command_argv,
    _decode_output,
    drive_guard,
    _drive_mutex,
    _fail,
    guarded_drive,
    MAX_INPUT,
    _record,
    Refusal,
    _require_root,
    _run,
    runtime_path,
    _SAFE_STEP,
    _safe_step,
    _scratch_root,
    _stop_process_group,
    sync_lock_path,
    SYSTEMCTL,
    _systemctl,
)
from ._runtime_devices import (
    BLKID,
    _block_graph,
    _component,
    _device_identity,
    _direct_slaves,
    _fixture_identity,
    _IDENTITY,
    _list_holders,
    MOUNT_ESCAPE,
    _mount_for_target,
    MOUNTINFO,
    _mountinfo,
    ROLE,
    _role_info,
    role_partition,
    _safe_resolve,
    _stat_block,
    STAT_FIXTURE,
    _stat_path_identity,
    SYS_DEV_BLOCK,
    _sysfs_block_name,
    _sysfs_dev,
)
from ._runtime_mounts import (
    CRYPTSETUP,
    FINDMNT,
    _mapper_state,
    _mount_readback,
    _observe_mount_and_mapper,
    _observed_holder_info,
    _parse_status_backing,
    _read_regular_nofollow,
    require_fixed_units,
    _SAFE_UNIT,
    _systemctl_load_state,
    _systemctl_state,
    _unit_declares_mountpoint,
    UNIT_DIR,
    _unit_file_readback,
    _vault_is_mounted,
)
from ._runtime_services import (
    _list_enabled_nas_services,
    _observe_nas_services,
    _service_active,
    _SERVICE_POLL_INTERVAL_SECONDS,
    _SERVICE_SETTLE_BOUND_SECONDS,
    _service_state_once,
    _SERVICE_STATE_RETURN_CODES,
    _SERVICE_TRANSITIONAL_STATES,
    _snapshot_after_start,
    _start_nas_services,
    _stop_fixed_unit,
    _stop_service,
    _track_started_service,
    _update_services_not_running,
)
from ._runtime_roles import (
    _attach_failure,
    attach_role,
    detach_role,
    _export_for_role,
    _info_for,
    key_record_for_role,
    KEYMAN_EXPORTER,
    open_role,
    _receipt,
    _share_step,
)

# Keep the original facade annotation metadata.
ROLE: dict[str, dict[str, str]]
_drive_fd: int | None


def __getattr__(name: str) -> Any:
    # The guard rebinds these values while it holds the lock.
    if name in {"_drive_depth", "_drive_fd"}:
        return getattr(_runtime_core, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted((globals().keys() - {"_runtime_core"}) | {"_drive_depth", "_drive_fd"})
