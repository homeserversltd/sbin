"""Shared runtime for the additive Transmission staff sequence."""
from __future__ import annotations

import base64
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import time
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence, cast

from agathodaimon._envelope import EnvelopeError, attach as attach_envelope, read as read_envelope
from agathodaimon._nidus import unit as nidus_unit
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root as nidus_runtime_root
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.write import atomic_replace_at
from agathodaimon.lib.keyman_export.index import (
    MISSING_KEY, PREFLIGHT_UNOBSERVABLE, KeymanExportError,
    _export as _keyman_export, export_credential,
)

# Re-export the historical runtime namespace, including private helpers.
from ._runtime_core import (
    check_reconnect_stop,
    command_argv,
    _config_coordinate,
    _CURL_REAP_RESERVE,
    DNS_PATH,
    HOLD_UNIT,
    HOST_ADDRESS,
    HOST_VETH,
    _IFACE_RE,
    IP,
    MAX_INPUT,
    NATIVE_UNIT,
    NFT,
    now_utc,
    NS_ADDRESS,
    NS_ADDRESS_ONLY,
    NS_GATEWAY,
    NS_VETH,
    _open_absolute_dir,
    _OPENVPN_RUN_FILE,
    _OPENVPN_RUN_NAME,
    _PORT_RE,
    read_regular,
    reconnect_cancellation,
    reconnect_launch,
    reconnect_readiness,
    _reconnect_ready_deadline,
    _reconnect_run_files,
    _reconnect_stopped,
    _replacement_stage,
    run,
    runtime_path,
    safe_unlink,
    _scratch_root,
    STATE_DIR,
    SYSCTL,
    TransmissionError,
    TRIP_MARKER,
    VPN_NAMESPACE,
    write_atomic,
)
from ._runtime_provider import (
    exported_credentials,
    exported_pia_dip_credentials,
    _flag_vpn,
    _KEY_EXPORT_POLL_INTERVAL,
    _KEY_EXPORT_TIMEOUT,
    KEYMAN,
    portal_port,
    _provider_alias,
    _provider_band_metadata,
    provider_bound_to_unit,
    provider_face,
    _provider_metadata,
    _provider_native_units,
    _PROVIDER_RE,
    _raw_request,
    _read_appliance_config,
    read_request,
    resolve_bound_provider,
    resolve_bound_vpn,
    resolve_provider,
    resolve_vpn,
    _safe_diagnostic,
    _validate_vpn_value,
    _vpn_field_error,
)
from ._runtime_nft import (
    _ct_state_bitmask,
    _ct_state_names,
    _enable_host_forwarding_and_nat,
    _ensure_namespace_output_rules,
    _ensure_nft_rule,
    ensure_rpc_lan_rules,
    _LAN_RPC_MARKER,
    _NAMESPACE_OUTPUT_CHAIN,
    _NAT_MASQUERADE_MARKER,
    _nft_expected_expr,
    _nft_expression_signature,
    _NFT_IGNORED_FIELDS,
    _nft_integer,
    _nft_left,
    _nft_list,
    _nft_meta_protocol,
    _nft_normalize_signatures,
    _nft_prefix,
    _nft_right,
    _nft_rule_comment,
    _nft_run,
    _nft_semantic,
    _nft_semantic_expressions,
    _OUTBOUND_FORWARD_MARKER,
    _RETURN_FORWARD_MARKER,
    _rule_semantically_matches,
    update_namespace_endpoint,
)
from ._runtime_namespace import (
    close_namespace_output,
    _ensure_command,
    _ensure_namespace,
    ensure_namespace,
    _ipv4_addresses,
    _link_data,
    link_up,
    _namespace_cleanup_probes,
    _namespace_default_route,
    namespace_names,
    _read_dns_config,
    _read_route_device,
    teardown_namespace,
)
from ._runtime_daemon import (
    claim_notify_socket,
    CURL,
    _curl_config_value,
    _curl_http,
    _CURL_PRE_REQUEST_CONNECTION_CODES,
    notify_ready,
    rpc_call,
    rpc_get_peer_port,
    rpc_rescan,
    rpc_set_download_settings,
    rpc_set_peer_port,
    start_unit,
    stop_unit,
    unit_active,
    _unit_command,
    unit_state,
    wait_for_rpc_ready,
    wait_unit_state,
)
from ._runtime_status import (
    _CALL_STARTED,
    failure_receipt,
    finish,
    _freshness_deadline,
    _journal_stdout,
    _log_token,
    _MAX_RECEIPT_STEPS,
    peer_readback_is_fresh,
    print_receipt,
    read_provider_state,
    receipt,
    remove_provider_state,
    _stamp,
    state_is_fresh,
    status_read,
    _status_unit_read,
    _timestamp_seconds,
    write_provider_state,
)


# Preserve the facade's original module annotation metadata.
_reconnect_stopped: ContextVar[Callable[[], bool] | None]
_reconnect_ready_deadline: ContextVar[float | None]
_reconnect_run_files: ContextVar[dict[str, tuple[int, int]] | None]

def __getattr__(name: str) -> Any:
    if name == "CONFIG_PATH":
        return _config_coordinate()
    raise AttributeError(name)
