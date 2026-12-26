"""Provider selection, backend loading, and credential custody."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Mapping

from agathodaimon._envelope import EnvelopeError, read as read_envelope
from agathodaimon.lib.keyman_export.index import (
    MISSING_KEY, PREFLIGHT_UNOBSERVABLE, KeymanExportError,
    _export as _keyman_export, export_credential,
)

from ._runtime_core import (
    _config_coordinate,
    MAX_INPUT,
    NATIVE_UNIT,
    read_regular,
    runtime_path,
    _scratch_root,
    TransmissionError,
)

KEYMAN = "/vault/keyman/keyman"
# Keyman owns the ephemeral exchange and its cleanup timer.
_KEY_EXPORT_TIMEOUT = 15.0
_KEY_EXPORT_POLL_INTERVAL = 0.05
_PROVIDER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


def read_request(*, known_fields: tuple[str, ...] = ("provider",),
                 declared_flags: tuple[str, ...] = ("vpn",)) -> Any:
    try:
        return read_envelope(known_fields=known_fields, declared_flags=declared_flags,
                             max_input_bytes=MAX_INPUT)
    except EnvelopeError as failure:
        cause = failure.__cause__
        if (str(failure) == "agathodaimon-envelope-input-too-large"
                or (isinstance(cause, json.JSONDecodeError) and cause.doc == "")):
            raise EnvelopeError("request-size-invalid") from None
        if isinstance(cause, OSError):
            # Keep the separate read-I/O outcome for callers such as release-trip.
            raise cause from None
        raise


def _provider_metadata() -> tuple[list[str], str]:
    path = Path(__file__).resolve().parent / "vpn" / "index.json"
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-provider-metadata-unreadable", "provider-metadata") from None
    providers = metadata.get("providers")
    default = metadata.get("defaultProvider")
    if (not isinstance(providers, list) or not providers
            or any(not isinstance(item, str) or not _PROVIDER_RE.fullmatch(item) for item in providers)
            or len(set(providers)) != len(providers)
            or not isinstance(default, str) or default not in providers):
        raise TransmissionError("transmission-provider-metadata-invalid", "provider-metadata")
    return providers, default


def _provider_band_metadata(provider: str) -> dict[str, Any]:
    providers, _default = _provider_metadata()
    if provider not in providers:
        raise TransmissionError("provider-unknown", "provider-resolution", {"providers": providers})
    path = Path(__file__).resolve().parent / "vpn" / provider / "index.json"
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-provider-metadata-unreadable", "provider-metadata") from None
    protocols = metadata.get("protocols")
    default = metadata.get("defaultProtocol")
    if (not isinstance(protocols, list) or not protocols
            or any(not isinstance(item, str) or not _PROVIDER_RE.fullmatch(item) for item in protocols)
            or len(set(protocols)) != len(protocols)
            or not isinstance(default, str) or default not in protocols):
        raise TransmissionError("transmission-provider-metadata-invalid", "provider-metadata")
    return metadata


def _read_appliance_config() -> dict[str, Any]:
    try:
        raw, _metadata = read_regular(_config_coordinate(), 4 * 1024 * 1024)
        value = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-portal-config-read-failed", "portal-row") from None
    if not isinstance(value, dict):
        raise TransmissionError("transmission-portal-config-invalid", "portal-row")
    return value


def _raw_request(request: Any) -> Mapping[str, Any]:
    value = getattr(request, "value", request)
    return value if isinstance(value, Mapping) else {}


def _flag_vpn(request: Any) -> tuple[bool, Mapping[str, Any] | None]:
    raw = _raw_request(request)
    payload = raw.get("payload")
    found = False
    result: dict[str, Any] = {}
    family_reset = False
    for container in (payload, raw):
        if not isinstance(container, Mapping):
            continue
        flags = container.get("flags")
        if not isinstance(flags, Mapping):
            continue
        exousia = flags.get("exousia")
        scopes = [exousia, flags] if isinstance(exousia, Mapping) else [flags]
        for scope in scopes:
            if "vpn" not in scope:
                continue
            found = True
            value = scope.get("vpn")
            if value is None:
                family_reset = True
                result.clear()
            elif isinstance(value, Mapping):
                family_reset = False
                result.update(value)
            else:
                raise TransmissionError("transmission-vpn-family-unknown", "vpn-flags")
    if family_reset:
        return True, None
    return found, result if found else None


def _provider_alias(request: Any) -> tuple[bool, Any]:
    raw = _raw_request(request)
    payload = raw.get("payload")
    for source in (payload, raw):
        if isinstance(source, Mapping) and "provider" in source:
            return True, source.get("provider")
    return False, None


def _vpn_field_error(field: str) -> TransmissionError:
    return TransmissionError("transmission-vpn-" + field + "-unknown", "vpn-options",
                             {"field": field})


def _validate_vpn_value(field: str, value: Any, allowed: set[Any] | None = None) -> Any:
    if value is None:
        return None
    if field in {"dip", "rescan"}:
        if isinstance(value, bool):
            return value
        raise _vpn_field_error(field)
    if field == "region":
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
            return value
        raise _vpn_field_error(field)
    if allowed is not None and isinstance(value, str) and value in allowed:
        return value
    raise _vpn_field_error(field)


def resolve_vpn(request: Any) -> tuple[dict[str, Any], list[str]]:
    """Compose the config.json standing choice with field-wise Alkahest overrides."""
    providers, default_provider = _provider_metadata()
    appliance = _read_appliance_config()
    standing = appliance.get("transmission", {})
    if standing is None:
        standing = {}
    if not isinstance(standing, Mapping):
        raise TransmissionError("transmission-vpn-config-invalid", "vpn-config")
    config_vpn = standing.get("vpn", {})
    if config_vpn is None:
        config_vpn = {}
    if not isinstance(config_vpn, Mapping):
        raise TransmissionError("transmission-vpn-config-invalid", "vpn-config")

    values: dict[str, Any] = {field: config_vpn.get(field) for field in
                              ("provider", "protocol", "region", "dip", "dns")}
    values["rescan"] = standing.get("rescan")
    alias_present, alias = _provider_alias(request)
    if alias_present:
        values["provider"] = alias
    flags_present, overrides = _flag_vpn(request)
    family_reset = flags_present and overrides is None
    if family_reset:
        values = {field: None for field in
                  ("provider", "protocol", "region", "dip", "dns", "rescan")}
    elif overrides is not None:
        for field in ("provider", "protocol", "region", "dip", "dns", "rescan"):
            if field in overrides:
                values[field] = overrides[field]

    provider = _validate_vpn_value("provider", values.get("provider"), set(providers))
    provider = provider or default_provider
    band = _provider_band_metadata(provider)
    protocols = set(band["protocols"])
    protocol = _validate_vpn_value("protocol", values.get("protocol"), protocols)
    protocol = protocol or band["defaultProtocol"]
    region = _validate_vpn_value("region", values.get("region"))
    dip = _validate_vpn_value("dip", values.get("dip"))
    dns = _validate_vpn_value("dns", values.get("dns"), {"provider"})
    rescan = _validate_vpn_value("rescan", values.get("rescan"))
    return ({"provider": provider, "protocol": protocol, "region": region,
             "dip": bool(dip), "dns": dns, "rescan": bool(rescan),
             "unitOverridePropagated": False}, providers)


def _provider_native_units() -> dict[str, str | None]:
    providers, _default = _provider_metadata()
    result: dict[str, str | None] = {}
    for provider in providers:
        metadata = _provider_band_metadata(provider)
        native_unit = metadata.get("nativeUnit")
        if native_unit is not None and (not isinstance(native_unit, str)
                                        or not native_unit.endswith(".service")
                                        or "/" in native_unit or "\x00" in native_unit):
            raise TransmissionError("transmission-provider-metadata-invalid", "provider-metadata")
        result[provider] = native_unit
    return result


def provider_bound_to_unit(unit: str = NATIVE_UNIT) -> str:
    bindings = _provider_native_units()
    matches = sorted(provider for provider, native_unit in bindings.items()
                     if native_unit == unit)
    if len(matches) != 1:
        raise TransmissionError("transmission-native-unit-provider-unbound", "provider-binding",
                                {"nativeUnit": unit, "boundProviders": matches})
    return matches[0]


def resolve_bound_vpn(request: Any) -> tuple[dict[str, Any], list[str]]:
    options, providers = resolve_vpn(request)
    bound = provider_bound_to_unit()
    if options["provider"] != bound:
        raise TransmissionError("provider-not-bound", "provider-binding",
                                {"boundProvider": bound, "requestedProvider": options["provider"],
                                 "nativeUnit": NATIVE_UNIT})
    return options, providers


def resolve_provider(request: Any) -> tuple[str, list[str]]:
    options, providers = resolve_vpn(request)
    return options["provider"], providers


def resolve_bound_provider(request: Any) -> tuple[str, list[str]]:
    options, providers = resolve_bound_vpn(request)
    return options["provider"], providers


def provider_face(provider: str, protocol: str | None = None) -> Any:
    providers, _default = _provider_metadata()
    if provider not in providers:
        raise TransmissionError("provider-unknown", "provider-resolution", {"providers": providers})
    band = _provider_band_metadata(provider)
    if protocol is not None and protocol not in band["protocols"]:
        raise _vpn_field_error("protocol")
    path = Path(__file__).resolve().parent / "vpn" / provider / "index.py"
    if not path.is_file():
        raise TransmissionError("transmission-provider-band-unreadable", "provider-load")
    module_name = "agathodaimon.face_transmission_vpn_" + provider
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise TransmissionError("transmission-provider-band-unreadable", "provider-load")
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "agathodaimon"
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        raise TransmissionError("transmission-provider-band-unreadable", "provider-load") from None
    for name in ("prepare_endpoint", "connect", "forward", "keepalive", "teardown", "select_protocol"):
        if not callable(getattr(module, name, None)):
            raise TransmissionError("transmission-provider-face-incomplete", "provider-load")
    if not callable(getattr(module, "dns_server", None)):
        raise TransmissionError("transmission-provider-face-incomplete", "provider-load")
    return module


def portal_port() -> int:
    config = _read_appliance_config()
    try:
        portals = config["tabs"]["portals"]["data"]["portals"]
    except (TypeError, KeyError):
        raise TransmissionError("transmission-portal-map-invalid", "portal-row") from None
    if not isinstance(portals, list):
        raise TransmissionError("transmission-portal-map-invalid", "portal-row")
    rows = [row for row in portals if isinstance(row, dict)
            and isinstance(row.get("name"), str) and row["name"].casefold() == "transmission"]
    if len(rows) != 1:
        raise TransmissionError("transmission-portal-row-missing-or-ambiguous", "portal-row")
    port = rows[0].get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise TransmissionError("transmission-portal-port-invalid", "portal-row")
    return port


@contextmanager
def exported_credentials(service: str) -> Iterator[tuple[str, str]]:
    providers, _default = _provider_metadata()
    if (not isinstance(service, str) or not _PROVIDER_RE.fullmatch(service)
            or service not in set(providers) | {"transmission"}):
        raise TransmissionError("transmission-key-service-invalid", "key-export")
    scratch = _scratch_root()
    if os.geteuid() != 0 and scratch is None:
        raise TransmissionError("transmission-root-required", "key-export")
    context: dict[str, str] = {}
    if scratch is not None:
        context = {"scratch_root": str(scratch), "exporter": str(runtime_path(KEYMAN))}
    deadline = time.monotonic() + _KEY_EXPORT_TIMEOUT
    while True:
        try:
            username_bytes, password_bytes = export_credential(service, **context)
            break
        except KeymanExportError as error:
            if error.signal == PREFLIGHT_UNOBSERVABLE and time.monotonic() < deadline:
                time.sleep(_KEY_EXPORT_POLL_INTERVAL)
                continue
            raise TransmissionError("transmission-key-export-" + error.signal, "key-export") from None
    try:
        try:
            username = username_bytes.decode("utf-8")
            password = password_bytes.decode("utf-8")
        except UnicodeError:
            raise TransmissionError("transmission-key-export-invalid", "key-export") from None
        if any(ch in username + password for ch in "\r\n\x00"):
            raise TransmissionError("transmission-key-export-invalid", "key-export")
        yield username, password
    finally:
        for material in (username_bytes, password_bytes):
            for index in range(len(material)):
                material[index] = 0


def _safe_diagnostic(raw: bytes | str | None, secrets_to_redact: tuple[str, ...] = ()) -> str:
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", "replace")
    elif isinstance(raw, str):
        text = raw
    else:
        text = ""
    for secret in secrets_to_redact:
        if secret:
            text = text.replace(secret, "[redacted]")
    text = re.sub(r"https?://[^\s?#\"']+\?[^\s\"']*", "[url-with-query-redacted]", text)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return " ".join(text.split())[:240]


@contextmanager
def exported_pia_dip_credentials() -> Iterator[tuple[str, str]]:
    """Narrow Transmission adapter for Keyman's literal ``pia-dip`` credential."""
    scratch = _scratch_root()
    if os.geteuid() != 0 and scratch is None:
        raise TransmissionError("transmission-root-required", "key-export")
    context: dict[str, str] = {}
    if scratch is not None:
        context = {"scratch_root": str(scratch), "exporter": str(runtime_path(KEYMAN))}
    username_bytes = bytearray()
    password_bytes = None
    try:
        try:
            # The public credential-name gate rejects hyphens. Keep the exact
            # legacy key name and delegate all lock/exchange custody to _export.
            password_bytes = _keyman_export(
                "pia-dip", context.get("scratch_root"), context.get("exporter"), username_bytes)
        except KeymanExportError as error:
            if error.signal == MISSING_KEY:
                raise TransmissionError("transmission-pia-dip-key-absent", "dip-key-export") from None
            raise TransmissionError("transmission-key-export-" + error.signal, "dip-key-export") from None
        try:
            username = username_bytes.decode("utf-8")
            password = password_bytes.decode("utf-8")
        except UnicodeError:
            raise TransmissionError("transmission-pia-dip-key-invalid", "dip-key-export") from None
        if not username or not password or any(ch in username + password for ch in "\r\n\x00"):
            raise TransmissionError("transmission-pia-dip-key-invalid", "dip-key-export")
        yield username, password
    finally:
        for material in (username_bytes, password_bytes):
            if material is not None:
                material[:] = b"\x00" * len(material)
