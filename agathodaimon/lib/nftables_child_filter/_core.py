"""Caduceus firewall staff actuator backed only by its owned drop-ins."""
from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence, cast

from agathodaimon._envelope import EnvelopeError
from agathodaimon._nidus import unit
from agathodaimon._nidus.lock import held_dir
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.write import atomic_replace_at
from agathodaimon.lib.kea_dhcp.index import DhcpError, DhcpManager

# Re-export the historical runtime namespace, including private helpers.
from ._policy import (
    ACCESS_LINE,
    _admit_private,
    canonical_fqdns,
    canonical_mac,
    DEFAULT_POLICY,
    DEFAULT_UNBOUND_CONFIG,
    FirewallRefused,
    FQDN,
    _global_local_zones,
    HOME_ZONES,
    MAC,
    MAX_FQDNS,
    MAX_INPUT_BYTES,
    _parse_unbound,
    _render_unbound,
    _valid_unbound_zone_name,
    _validate_intent,
    VIEW_NAME,
    view_name,
    ZONE,
)
from ._nft import (
    _canonical_resolvers,
    DEFAULT_NFT,
    DEFAULT_NFTABLES_CONFIG,
    _expected_live_table,
    _json_resolver_elements,
    LAN_DEFINE,
    _lan_interface,
    _nft_bytes,
    _nft_inert_bytes,
    _nft_policy_key,
    _nft_state_key,
    NftState,
    _parse_json_match,
    _parse_live_nft,
    _parse_live_rule,
    _parse_nft,
    _policy_state,
    _resolver_addresses,
    WAN_DEFINE,
    _wan_interface,
)
from ._files import (
    CHECKCONF,
    _create_temp,
    _ensure_nft_parent,
    _file_xattrs,
    FileImage,
    FileInstallFailure,
    _fsync_parent,
    _install,
    _lock_parents,
    MAX_FILE_BYTES,
    MAX_OUTPUT_BYTES,
    NEW_FILE_MODE,
    NFT,
    _open_directory,
    _place_existing_inode,
    _reload_unbound,
    _restore,
    _run,
    _same_snapshot,
    _snapshot,
    _stage_validate,
    _temp_path,
    UNBOUND_CONTROL,
    _unbound_view_missing,
    _validate_nft,
    _validate_unbound,
)
from ._transaction import (
    _apply_transaction,
    _live_state,
    _live_table,
    _prove_live_dns,
    _prove_live_dns_absent,
    _prove_live_nft,
    _read_images,
    _revision,
    _stage_and_check,
)
from ._dispatch import (
    _bind_policies,
    _dhcp_manager,
    dispatch,
    _enforce_readback,
    _enforcement,
    _get_reservations,
    _lease_rows,
    _neighbor_rows,
    _observed_projection,
    _receipt,
    _reservation_for,
    _reservation_rows,
    _router_for_ip,
)
