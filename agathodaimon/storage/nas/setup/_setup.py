"""Root-only, single-door NAS disk setup transaction."""
from __future__ import annotations

# Preserve the historical namespace, including imported helpers.
import json
import os
import posixpath
import pwd
import grp
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import io
from pathlib import Path
from typing import Any, Callable, Sequence

from agathodaimon._nidus.lock import LockUnavailable, acquire_fd
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon._nidus.run import popen, run
from agathodaimon.lib.keyman_export.index import KEYMAN, KeymanExportError, export_credential
from agathodaimon.lib.keyman_custody.custody import call as custody_call
from agathodaimon.storage.nas.runtime import (
    Refusal,
    ROLE,
    _block_graph,
    _component,
    _device_identity,
    _list_enabled_nas_services,
    _mapper_state,
    _mount_readback,
    _mountinfo,
    _systemctl,
    _systemctl_state,
    _update_services_not_running,
    attach_role,
    command_argv,
    drive_guard,
    key_record_for_role,
    runtime_path,
)

from ._setup_support import (
    attach_envelope,
    _command,
    _config_source,
    _decode_output,
    _envelope_refusal,
    EnvelopeError,
    Interrupted,
    _load_config,
    MAX_INPUT,
    _OCTAL_MODE,
    _parse_config,
    read_envelope,
    _read_envelope_text,
    _read_regular_nofollow,
    _record,
    _request,
    _resolve_group,
    _resolve_user,
    _run,
    _SAFE_DEVICE,
    _SAFE_NAME,
    _safe_step,
    _stop_process_group,
)
from ._setup_preflight import (
    BLKID,
    _capture_early_partition_identity,
    _check_mountpoint_conflict,
    _count_nodes,
    GPT_LINUX_LUKS_TYPE,
    LSBLK,
    _lsblk_tree,
    _normalize_pkname,
    _partition_path,
    plan,
    _preflight,
    _preflight_reobserve,
    _probe_block_from_tree,
    _probe_partition_type,
    _probe_partlabel,
    _seat_info,
    SGDISK,
    SYS_DEV_BLOCK,
    UDEVADM,
    _validate_vault_and_protected_mounts,
    _walk_nodes,
)
from ._setup_provision import (
    _cleanup_key,
    _create_key,
    CRYPTSETUP,
    _export_again,
    _export_named_key,
    _filesystem_type,
    _format_span,
    _key_path,
    _keyman_receipt,
    _KEYMAN_SIGNAL_MAP,
    _luks_is_luks,
    MKFS_XFS,
    _read_key_file,
    _verify_luks2,
    WIPEFS,
    _zero,
)
from ._setup_permissions import (
    _apply_permissions,
    _collect_fd_tree,
    _ensure_mountpoint_directory,
    _open_directory_nofollow,
    _open_or_create_child,
    _permission_mount_guard,
    PORTAL_FOLDER_LAYOUT,
    PortalFolderLayoutRow,
    _same_filesystem_tree,
    _seat_change,
    _seat_final_permissions,
    _seat_path,
)
from ._setup_portals import _portal_layout_actual, _seed_calibre_library, _seed_portal_layout
from ._setup_rollback import (
    _rollback,
    _rollback_receipt,
    _rollback_stop_owned_unit,
    _rollback_systemctl_state,
    _rollback_target_guard,
    _run_rollback_command,
)
from ._setup_transaction import (
    _execute,
    format,
    key_create,
    LOCK_PATH,
    _merge_attach_receipt,
    _perform,
    rollback,
    seat,
    _seat_span,
)

# Keep the original facade annotation metadata.
PORTAL_FOLDER_LAYOUT: dict[str, tuple[PortalFolderLayoutRow, ...]]
