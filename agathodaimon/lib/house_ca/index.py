"""Privileged Hestia Anchor household certificate primitives.

The nine public primitives are deliberately independently callable.  This module
is the sole Python writer of its disposable-root certificate, proxy and state
surfaces; ``state_commit`` is the sole durable-state writer.
"""
from __future__ import annotations

import base64
import contextlib
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from agathodaimon._nidus import unit, write as nidus_write
from agathodaimon._nidus.lock import LockUnavailable, held_dir
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon._nidus.refusal import Refusal
from agathodaimon._nidus.run import run as nidus_run

# Keep the legacy namespace, including private helpers used by callers.
from agathodaimon.lib.house_ca._certificates import (
    BUNDLE_METADATA, _assert_ca_only, _assert_trust_install_ca_only, _bundle_bytes,
    _bundle_fingerprint_if_present, _bundle_metadata, _bundle_path, _ca_bytes_fingerprint,
    _csr_identity, _csr_sans, _export_bundle_file, _make_root, _root_valid, _split_sans,
    _standing_leaf, bundle_export, bundle_read, ensure_root, issue_leaf, sign_csr,
)
from agathodaimon.lib.house_ca._child_ca import (
    _CHILD_CA_DN, _CHILD_DNS_LABEL, _CHILD_DNS_SUFFIX, _CHILD_LEAF_EXTENSIONS, _CHILD_ROLES,
    _CHILD_RSA_BITS, _CHILD_SITE_BODY, _CHILD_SITE_HEADER, _CHILD_SUB_CA_EXTENSIONS, _child_bounds,
    _child_ca_pathlen, _child_dns, _child_existing_public_key, _child_expiry, _child_failure,
    _child_file_digest, _child_generate_key, _child_issue, _child_nginx_validation, _child_receipt,
    _child_request, _child_sans, _child_site, _child_ssl, _child_subject, _public_pem,
    _require_child_rsa3072, _validate_child_sub_ca, _verify_child_chain, child_sub_ca_stop,
    install_child_sub_ca_and_leaf, prepare_child_sub_ca_csr, sign_child_sub_ca,
)
from agathodaimon.lib.house_ca._core import (
    CSR_MAX_BYTES, PLATFORMS, SCHEMA, _days_remaining, _emit, _expiry_time, _fingerprint,
    _generation, _headless_profile, _leaf_stem, _merge_inventory, _not_after, _path, _profile,
    _profile_path, _receipt, _refusal, _reload_nginx, _root, _run, _state_owner, _validated_state,
    _write_state, cert_dir, house_ca_lock, state_commit, state_path,
)
from agathodaimon.lib.house_ca._lifecycle import (
    _cert_dir_leaves, _nearest_leaf_expiry, _portal_route_preflight, _pq_posture,
    _read_optional_text, _rotation_backup, _rotation_portals, constituent_lock, portal_admit,
    portal_retire, rotate_ca, status,
)
from agathodaimon.lib.house_ca._nginx import (
    HESTIA_HTTP, HESTIA_PROXY, HESTIA_TLS, _CLASSICAL_TLS_GROUPS, _PQ_TLS_GROUPS,
    _TLS_CURVE_DIRECTIVE, _hestia_inputs, _hestia_render, _hestia_row, _hestia_seat,
    _nginx_location, _nginx_safe, _openssl_read, _policy_options, _render_hestia_tls,
    _route_options, _supported_tls_groups, _tailnet_name, apply_nginx,
)
from agathodaimon.lib.house_ca._trust import (
    _bridge_browser, _browser_bridge, _expected_root_fingerprint, _trust_bundle_readback,
    _trust_file_bytes, _trust_refresh_command, _trust_refusal, _trust_store_layout, trust_install,
)
