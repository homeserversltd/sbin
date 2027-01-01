"""Household inbox and notification settings, through this device's system service."""
from __future__ import annotations

import json
import re

from datetime import datetime, timedelta, timezone
from http.client import HTTPException
from posixpath import basename
import threading
import urllib.error
import urllib.request
from typing import Any, Callable
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon.carapace import normalize_profile

from ._attendance import GATE, PIN_REFUSALS
from ._backup_pair import choose_drive
from . import _common
from ._common import _receipt_ok, _refusal_signal, build_settings_widget
from ._common_widgets import resolve_icon_name
from ._harmonia_updates_doors import (
    INTERACTABLES_DOOR, STATS_LATEST_DOOR, parse_stored_update_check, update_behind_label,
)
from agathodaimon._nidus.receipt_fields import nullable_signal

PLUG = {"id": "notifications", "title": "Notifications", "icon": "preferences-system-notifications-symbolic", "order": 0, "parent": None}
_PENDING_NOTIFICATIONS_DOOR = (
    "/api/v1/appliance/household-notification-ledger/"
    "list-the-pending-household-notifications-by-reading-the-ledger-or-asking-the-gateway"
)
_SEAT_IDENTITY_DOOR = "/api/v1/network/ruyi-staff-roster/read-the-identity-of-this-seat-by-its-own-mac-with-optional-stats"
_HOUSE_CA_STATUS_DOOR = "/api/v1/network/house-ca/status-the-house-ca-root-and-leaf-certificates-and-their-validity"
_PAIR_YES_DOOR = ("/api/v1/storage/backup-box-pairing/"
                  "admit-the-homeserver-ask-to-hold-a-backup-drive-on-this-box-checking-the-drive-first")

GUEST_INSTRUCTION = "Accept this in your HomeServer settings."
GATEWAY_INSTRUCTION = "Open your HomeServer settings to act on this."
UPDATE_INSTRUCTION = "Open Updates in Settings to install this update."
# A link-up door answers this when its attendance is absent or stale; it asks the PIN like the rest.
ADMIN_REFUSALS = PIN_REFUSALS | {"link-up-admin-required"}
SPECS = [
    {"field": "do_not_disturb", "title": "Do not disturb", "kind": "switch"},
]


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _posted_datetime(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _posted_label(value: str) -> str:
    posted = _posted_datetime(value)
    if posted is None:
        return ""
    local = posted.astimezone()
    today = datetime.now().astimezone().date()
    clock = local.strftime("%H:%M")
    if local.date() == today:
        return f"Today {clock}"
    if local.date() == today - timedelta(days=1):
        return f"Yesterday {clock}"
    return f"{local.strftime('%b')} {local.day}, {clock}"


def _notification_time(row: dict[str, Any]) -> datetime:
    return _posted_datetime(row["posted_at"]) or datetime.min.replace(tzinfo=timezone.utc)


def _fold(items: list[dict[str, Any]], *, gateway: bool) -> list[dict[str, Any]]:
    """Fold only rows with a known kind and body; keep newest row's fields."""
    groups: dict[tuple[str, str, str, bool], dict[str, Any]] = {}
    folded = []
    for item in sorted(items, key=_notification_time, reverse=True):
        identity = item["mac"] or item["hostname"]
        # A newer read-only ask from the same sender must not hide the local Yes.
        key = (item["kind"], identity.casefold(), item["state"], not gateway and bool(item.get("act")))
        if item["kind"] and identity and key in groups:
            groups[key]["count"] += 1
            continue
        item["count"] = 1
        folded.append(item)
        if item["kind"] and identity:
            groups[key] = item
    return folded


def _get_json(path: str, base: str | None = None) -> tuple[int, dict[str, Any] | None]:
    limit = 16 * 1024 * 1024 if path == "/api/v1/ruyi" else 256 * 1024
    if base is None:
        status, _, raw = _common._local_request(path, headers={"Accept": "application/json"}, timeout=4, max_bytes=limit + 1)
    else:
        request = urllib.request.Request(base + path, headers={"Accept": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            response = opener.open(request, timeout=4)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.code
            raw = response.read(limit + 1)
    if status in (404, 405, 501):
        return status, None
    if len(raw) > limit:
        raise ValueError("response too large")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("response is not an object")
    return status, value


def _post_json(path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
    status, _, raw = _common._local_request(path, method="POST", body=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"}, timeout=4, max_bytes=256 * 1024 + 1)
    if status in (404, 405, 501):
        return status, None
    if len(raw) > 256 * 1024:
        raise ValueError("response too large")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("response is not an object")
    return status, value


def _refusal(value: dict[str, Any]) -> str:
    signal = _refusal_signal(value) or _text(value.get("signal"))
    return {
        "link-up-name-invalid": "Choose a valid household name on your HomeServer.",
        "link-up-name-taken": "That household name is already in use.",
        "link-up-admin-required": GUEST_INSTRUCTION,
        "link-up-accept-on-homeserver": GUEST_INSTRUCTION,
        "notification-act-on-homeserver": GATEWAY_INSTRUCTION,
        "notification-not-pending": "This notification was already handled.",
        "backup-pair-drive-absent": "Plug the backup drive into this device, then press Yes.",
        "backup-pair-drive-needs-format": "This drive has to be formatted to use it.",
        "backup-pair-drive-choice-required": "Choose one of the available USB drives and try again.",
        "backup-pair-ask-not-standing": "Your HomeServer is not asking this device any more.",
        "backup-pair-already-accepted": "This device is already paired with your HomeServer.",
        "nas-backup-too-small": "This drive is too small for your NAS.",
        "nas-drive-not-blank": "This drive holds files. Erase it to use it.",
        "nas-prefire-unavailable": "The drive check is not available right now.",
        "mirror-home-unproven": "This device cannot confirm your HomeServer.",
        "backup-drive-ask-failed": "Pairing did not go through. Try again.",
    }.get(signal, "Notifications are not available on this device yet.")


def _own_mac() -> str:
    try:
        status, receipt = _post_json(_SEAT_IDENTITY_DOOR, {"seat": "1"})
        if status != 200 or not receipt or receipt.get("ok") is not True or receipt.get("service") != "caduceus":
            return ""
        seat = receipt.get("seat")
        mac = _text(seat.get("mac")).lower() if isinstance(seat, dict) else ""
        return mac if re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) else ""
    except (OSError, HTTPException, ValueError, urllib.error.URLError):
        return ""


def _read_notifications_model() -> dict[str, Any]:
    """Transient ledger projection; missing doors are quiet, failed reads are not."""
    model: dict[str, Any] = {
        "state": "unavailable", "pending_count": None, "notifications": [],
        "message": "Notifications are unavailable. Try again.", "admin_mode": False, "own_mac": "",
    }
    try:
        status, receipt = _post_json(_PENDING_NOTIFICATIONS_DOOR, {})
        noun, verb = _PENDING_NOTIFICATIONS_DOOR.removeprefix("/api/v1/").rsplit("/", 1)
        stop = receipt.get("stop") if receipt is not None else None
        matches = (receipt is not None and receipt.get("schema") == "caduceus.staff.receipt.v1"
                   and isinstance(stop, dict) and stop.get("noun") == noun and stop.get("verb") == verb)
        if status in (404, 405, 501):
            model.update(state="empty", pending_count=0, message="")
            return model
        if status >= 400 or (receipt is not None and receipt.get("ok") is False):
            model.update(state="refused", message=_refusal(receipt or {}))
            return model
        if receipt is None or not matches:
            return model
        if receipt.get("gateway") == "unreachable":
            model.update(state="unavailable", message="Your HomeServer could not be reached.")
            return model
        values = receipt.get("notifications")
        if values is None:
            values = []
        if not isinstance(values, list):
            return model
        gateway = _is_gateway()
        items = []
        own_mac = None
        for value in values:
            if not isinstance(value, dict):
                continue
            origin = value.get("from")
            origin = origin if isinstance(origin, dict) else {}
            hostname = _text(origin.get("hostname"))
            ipv4 = _text(origin.get("ipv4"))
            mac = _text(origin.get("mac"))
            names = value.get("names")
            names = [_text(name) for name in names if _text(name)] if isinstance(names, list) else []
            state = _text(value.get("state"))
            kind = _text(value.get("kind"))
            actions = value.get("actions")
            actions = [
                {"verb": _text(action.get("verb")), "label": _text(action.get("label")) or _text(action.get("verb"))}
                for action in (actions if isinstance(actions, list) else [])
                if isinstance(action, dict) and _text(action.get("verb")) and _text(action.get("verb")) != "pair-yes"
            ] if state == "pending" and _text(value.get("id")) else []
            item = {
                "id": _text(value.get("id")),
                "title": _text(value.get("title")) or "Household notification",
                "body": _text(value.get("body")),
                "posted_at": _text(value.get("posted_at")),
                "color": _text(value.get("color")),
                "kind": kind, "state": state,
                "hostname": hostname, "canonical_name": _text(origin.get("canonical_name")),
                "ipv4": ipv4, "mac": mac,
                "names": names, "actions": actions,
                "status": {"accepted": "Accepted", "dismissed": "Dismissed", "expired": "Expired"}.get(state, ""),
                "instruction": GUEST_INSTRUCTION if kind == "house-link-up" and state == "pending" else "",
            }
            act = value.get("act")
            fields = act.get("fields") if isinstance(act, dict) else None
            if state == "pending" and isinstance(act, dict) and act.get("verb") == "pair-yes":
                if own_mac is None:
                    own_mac = _own_mac()
                target = act.get("target")
                target_mac = target.get("mac") if isinstance(target, dict) else None
            else:
                target_mac = None
            if (own_mac and isinstance(act, dict) and isinstance(target_mac, str)
                    and target_mac.lower() == own_mac and isinstance(fields, dict)):
                homeserver_mac = fields.get("homeserver_mac")
                size = fields.get("main_size_bytes")
                if (isinstance(homeserver_mac, str)
                        and re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", homeserver_mac)
                        and type(size) is int and size >= 1):
                    item["act"] = {"verb": "pair-yes", "label": _text(act.get("label")) or "Yes", "fields": {
                        "homeserver_mac": homeserver_mac, "main_size_bytes": size}}
            if not gateway and not item.get("act"):
                if (state != "pending" or kind != "update-available"
                        or item["body"].casefold() == "0 modules behind"):
                    continue
                # An update notice's sender is the device that checked for updates.
                if own_mac is None:
                    own_mac = _own_mac()
                if not own_mac or mac.lower() != own_mac:
                    continue
                item["instruction"] = UPDATE_INSTRUCTION
                item["actions"] = []  # The ledger's Dismiss is a HomeServer action.
            items.append(item)
        items = _fold(items, gateway=gateway)
        if own_mac is None and items:
            own_mac = _own_mac()
        if gateway:
            count = sum(bool(item["actions"] or item.get("act")) for item in items)
        else:
            count = len(items)
        model.update(state="ready" if items else "empty", pending_count=count, notifications=items,
                     own_mac=own_mac or "", message="")
    except (OSError, HTTPException, ValueError, urllib.error.URLError):
        pass
    return model


def _default_gateway() -> str:
    try:
        reply = _common._settings_request(
            "/api/v1/network/default-gateway/read-the-ipv4-default-gateway-from-the-kernel-route-table", {})
        if _receipt_ok(reply) and isinstance(reply.get("gateway"), str):
            return reply["gateway"]
    except RuntimeError:
        pass
    return ""


def _seat_port() -> int | None:
    try:
        reply = _common._settings_request(
            "/api/v1/appliance/appliance-config/read-the-caduceus-seat-port-from-the-appliance-config-file", {})
        port = reply.get("seat_port")
        if _receipt_ok(reply) and not isinstance(port, bool) and isinstance(port, int) and 1 <= port <= 65535:
            return port
    except RuntimeError:
        pass
    return None


def _read_trust() -> dict[str, Any] | None:
    if _is_gateway():
        return None
    trust = {"state": "unavailable", "fingerprint": "", "gateway_fingerprint": "",
             "server": "", "message": "Your HomeServer could not be reached."}
    def named_read(path: str, base: str, limit: int) -> tuple[int, dict[str, Any] | None]:
        request = urllib.request.Request(
            base + path, data=b"{}", method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            response = opener.open(request, timeout=4)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.code
            raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("response too large")
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return status, None
        return status, value if isinstance(value, dict) else None

    def matches(status: int, value: dict[str, Any] | None, path: str) -> bool:
        noun, verb = path.removeprefix("/api/v1/").rsplit("/", 1)
        stop = value.get("stop") if isinstance(value, dict) else None
        return (status == 200 and isinstance(value, dict)
                and value.get("schema") == "caduceus.staff.receipt.v1"
                and isinstance(stop, dict) and stop.get("noun") == noun and stop.get("verb") == verb)

    try:
        status, own = _post_json(_HOUSE_CA_STATUS_DOOR, {})
        if status >= 400 or not own or own.get("ok") is False:
            return trust
        if _text(own.get("role")).lower() == "homeserver":
            return None
        trust["fingerprint"] = _text(own.get("ca_fingerprint"))
        gateway = _default_gateway()
        seat_port = _seat_port()
        if not gateway or seat_port is None:
            return trust
        roster_door = ("/api/v1/network/ruyi-staff-roster/"
                       "list-the-ruyi-staves-of-the-lan-with-their-trust-by-reading-the-store-and-sweeping-the-peers")
        seat_base = f"http://{gateway}:{seat_port}"
        status, roster = named_read(roster_door, seat_base, 16 * 1024 * 1024)
        if (not matches(status, roster, roster_door) or roster is None
                or not isinstance(roster.get("seat"), dict)
                or not isinstance(roster.get("staves"), list)):
            status, roster = _get_json("/api/v1/ruyi", seat_base)
        if status >= 400 or not roster or roster.get("ok") is False:
            return trust
        seat = roster.get("seat")
        staves = roster.get("staves")
        if not isinstance(seat, dict) or seat.get("ipv4") != gateway or not isinstance(staves, list):
            return trust
        mac = _text(seat.get("mac")).casefold()
        if not mac:
            return trust
        row = next((item for item in staves if isinstance(item, dict) and _text(item.get("mac")).casefold() == mac), None)
        port = row.get("caduceus_port") if row else None
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            return trust
        trust["server"] = f"{gateway}:{port}"
        server_base = f"http://{trust['server']}"
        status, remote = named_read(_HOUSE_CA_STATUS_DOOR, server_base, 256 * 1024)
        if (not matches(status, remote, _HOUSE_CA_STATUS_DOOR) or remote is None
                or status >= 400 or remote.get("ok") is False):
            return trust
        served = _text(remote.get("ca_fingerprint"))
        if not served:
            return trust
        trust["gateway_fingerprint"] = served
        recorded = trust["fingerprint"]
        browser_trust = own.get("browser_trust", True)
        if recorded and recorded.casefold() != served.casefold():
            trust.update(state="renew", message="HomeServer trust needs to be renewed.")
        elif (own.get("bundle_installed") is not True or not recorded
              or (browser_trust is not True and browser_trust is not None)):
            trust.update(state="accept", message="Accept HomeServer trust on this device.")
        else:
            trust.update(state="trusted", message="Trusted")
    except (OSError, HTTPException, ValueError, TypeError, urllib.error.URLError):
        pass
    return trust


def _read_pending_config_diffs() -> list[str]:
    """Project the local feed, without creating a household ledger row."""
    try:
        status, receipt = _post_json(INTERACTABLES_DOOR, {})
    except (OSError, HTTPException, ValueError):
        return []
    if status != 200 or not receipt or receipt.get("ok") is not True:
        return []
    items = receipt.get("interactables")
    if not isinstance(items, list):
        return []
    filenames: dict[str, str] = {}
    for item in items:
        if not isinstance(item, dict) or item.get("silenced") is True:
            continue
        identifier = _text(item.get("id"))
        target = _text(item.get("target_path"))
        if identifier and target:
            filenames.setdefault(identifier, basename(target.rstrip("/")))
    return list(filenames.values())


def _trust_pending(trust: dict[str, Any] | None) -> bool:
    return trust is not None and trust.get("state") in ("accept", "renew")


def _reconcile_local_update(model: dict[str, Any]) -> None:
    """The local check replaces only the local update card, never a ledger row on disk."""
    try:
        status, receipt = _post_json(STATS_LATEST_DOOR, {})
    except (OSError, HTTPException, ValueError):
        return
    if not 200 <= status < 300:
        return
    known, pending, count, checked_at = parse_stored_update_check(receipt)
    if not known:
        return

    own_mac = model["own_mac"]
    items = [item for item in model["notifications"]
             if item["kind"] != "update-available" or item["mac"].lower() != own_mac]
    if pending is True:
        own_mac = own_mac or _own_mac()
        posted_at = ""
        if checked_at is not None:
            try:
                posted_at = datetime.fromtimestamp(checked_at, timezone.utc).isoformat()
            except (OverflowError, OSError, ValueError):
                pass
        items.append({
            "id": f"update-available:{own_mac or 'local'}", "kind": "update-available",
            "state": "pending", "color": "blue", "title": "Update available",
            "body": update_behind_label(count, fallback="Updates waiting"), "posted_at": posted_at,
            "mac": own_mac, "instruction": UPDATE_INSTRUCTION, "actions": [], "count": 1,
            "hostname": "", "canonical_name": "", "ipv4": "", "names": [], "status": "",
        })
        items.sort(key=_notification_time, reverse=True)
    model.update(notifications=items, own_mac=own_mac)
    if model["state"] not in ("unavailable", "refused"):
        model.update(state="ready" if items else "empty", pending_count=len(items), message="")
    elif items:
        # A local update is useful, but does not make the household ledger reachable.
        model["pending_count"] = len(items)


def read_model() -> dict[str, Any]:
    model = _read_notifications_model()
    gateway = _is_gateway()
    if not gateway:
        _reconcile_local_update(model)
    trust = _read_trust()
    model["trust"] = trust
    filenames = [] if gateway else _read_pending_config_diffs()
    model["config_diffs"] = {"count": len(filenames), "filenames": filenames}
    local_cards = int(_trust_pending(trust)) + int(bool(filenames))
    if local_cards:
        model["pending_count"] = (model["pending_count"] or 0) + local_cards
    if model["state"] not in ("unavailable", "refused"):
        if model["notifications"] or local_cards:
            model.update(state="ready", message="")
        else:
            model["message"] = "No household notifications."
    return model


def _trust_fetch(server: str, renew: bool, prompt: Callable[[], str | None]) -> str:
    def post() -> tuple[int, dict[str, Any]]:
        status, _, raw = _common._local_request(
            "/api/v1/network/house-ca/install-the-house-ca-trust-bundle-fetched-from-a-named-peer-by-its-server",
            body=json.dumps({"server": server, "platform": "linux", "renew": renew}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json", **GATE.headers()},
            method="POST", timeout=330, max_bytes=256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            raise ValueError("response too large")
        receipt = json.loads(raw)
        if not isinstance(receipt, dict):
            raise ValueError("invalid receipt")
        return status, receipt

    try:
        status, receipt = _attended(post, prompt)
        if status < 400 and receipt.get("ok") is True:
            return ""
        signal = _text(nullable_signal(receipt.get("first_missing_signal")))
        if signal and signal != "none":
            return "Could not update trust: " + signal.replace("-", " ").replace("_", " ") + "."
    except RuntimeError as error:
        return str(error)
    except (OSError, HTTPException, ValueError, urllib.error.URLError):
        pass
    return "Could not update HomeServer trust. Try again."


def _profile() -> str:
    try:
        profile = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8"))
        return normalize_profile(profile.get("profile", ""))
    except (OSError, ValueError, AttributeError):
        return ""


def _is_gateway() -> bool:
    """Notification actions are answered only by the HomeServer's own system service."""
    return _profile() == "homeserver"


def _attended(post: Callable[[], tuple[int, dict[str, Any]]],
              prompt: Callable[[], str | None]) -> tuple[int, dict[str, Any]]:
    status, receipt = post()
    if not _receipt_ok(receipt) and _refusal_signal(receipt) in ADMIN_REFUSALS:
        GATE.ask(prompt)
        return post()
    return status, receipt


def _run_action(ident: str, verb: str, prompt: Callable[[], str | None]) -> dict[str, Any]:
    named_doors = {
        "accept": "/api/v1/appliance/household-notification-ledger/admit-one-house-link-up-notification-by-its-id",
        "hide": "/api/v1/appliance/household-notification-ledger/set-one-household-notification-hidden-on-by-its-id",
        "unhide": "/api/v1/appliance/household-notification-ledger/set-one-household-notification-hidden-off-by-its-id",
        "dismiss": "/api/v1/appliance/household-notification-ledger/retire-one-household-notification-from-view-by-its-id",
    }
    if verb in named_doors:
        path = named_doors[verb]
        data = json.dumps({"id": ident}).encode("utf-8")
    else:
        path = "/api/v1/appliance/household-notification-ledger/act-on-one-pending-household-notification-by-its-id-and-verb"
        data = json.dumps({"id": ident, "verb": verb, "fields": {}}).encode("utf-8")

    def post() -> tuple[int, dict[str, Any]]:
        status, _, raw = _common._local_request(path, body=data, method="POST", timeout=120,
            headers={"Content-Type": "application/json", "Accept": "application/json", **GATE.headers()})
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as error:
            raise RuntimeError("Could not read the system service’s response") from error
        if not isinstance(value, dict):
            raise RuntimeError("The system service returned an invalid response")
        return status, value

    try:
        _, receipt = _attended(post, prompt)
    except RuntimeError:
        raise
    except Exception as error:
        raise RuntimeError("The system service is unavailable") from error
    return receipt


def _run_pair_yes(item: dict[str, Any], confirm_erase: Callable[[str], bool],
                  prompt: Callable[[], str | None], choose: Callable[[list[dict[str, Any]]], str | None]) -> dict[str, Any]:
    # Delayed import avoids the existing backups -> notifications import cycle.
    from .backups import run_pair
    return run_pair({"fields": item["act"]["fields"]}, choose, confirm_erase, prompt)


def _watch(widget: Any, render: Callable[[dict[str, Any]], None]) -> Callable[..., None]:
    """One bounded read on entry or a deliberate refresh; no polling or disk state."""
    from gi.repository import GLib

    state = {"alive": False, "busy": False, "again": False, "generation": 0}

    def refresh(*_args: Any) -> None:
        if not state["alive"]:
            return
        if state["busy"]:
            state["again"] = True
            return
        state["busy"] = True
        generation = state["generation"]

        def finish(model: dict[str, Any]) -> bool:
            state["busy"] = False
            again, state["again"] = state["again"], False
            if state["alive"]:
                if generation == state["generation"]:
                    render(model)
                if again or generation != state["generation"]:
                    refresh()
            return False

        def read() -> None:
            GLib.idle_add(finish, read_model())

        threading.Thread(target=read, daemon=True).start()

    def mapped(_widget: Any) -> None:
        state["alive"] = True
        refresh()

    def unmapped(_widget: Any) -> None:
        state["alive"] = False
        state["generation"] += 1

    widget.connect("map", mapped)
    widget.connect("unmap", unmapped)
    return refresh


def build_indicator(activate: Callable[[], None]) -> tuple[Any, Callable[[dict[str, Any]], None]]:
    from gi.repository import Gio, Gtk, Pango

    button = Gtk.Button(tooltip_text="Notifications")
    line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    icon = Gio.ThemedIcon.new_from_names((PLUG["icon"], "notifications-symbolic", "mail-unread-symbolic"))
    line.append(Gtk.Image.new_from_gicon(icon))
    count = Gtk.Label(visible=False, single_line_mode=True, ellipsize=Pango.EllipsizeMode.NONE)
    line.append(count)
    button.set_child(line)

    def render(model: dict[str, Any]) -> None:
        pending = model["pending_count"]
        count.set_text(str(pending) if pending is not None else "")
        count.set_visible(pending is not None)
        button.set_tooltip_text(f"Notifications: {pending} waiting" if pending is not None else model["message"])

    # After the inbox supplies a snapshot, its render owns the badge. A header
    # read that finishes later must not overwrite the count for the visible list.
    inbox_seen = False

    def render_header(model: dict[str, Any]) -> None:
        if not inbox_seen:
            render(model)

    def render_inbox(model: dict[str, Any]) -> None:
        nonlocal inbox_seen
        inbox_seen = True
        render(model)

    _watch(button, render_header)

    def clicked(_button: Any) -> None:
        activate()

    button.connect("clicked", clicked)
    return button, render_inbox


def build_widget(on_model: Callable[[dict[str, Any]], None] | None = None,
                 open_plug: Callable[[str], bool] | None = None) -> Any:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk, Pango

    stack = Gtk.Stack(hexpand=True, vexpand=True)
    page = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vscrollbar_policy=Gtk.PolicyType.AUTOMATIC,
                              hexpand=True, vexpand=True)
    stack.add_named(page, "inbox")
    clamp = Adw.Clamp(maximum_size=900, tightening_threshold=600)
    page.set_child(clamp)
    inbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
    for edge in ("top", "bottom", "start", "end"):
        getattr(inbox, f"set_margin_{edge}")(18)
    clamp.set_child(inbox)
    refresh_button = Gtk.Button(label="Refresh")
    settings_button = Gtk.Button(label="Notification settings")
    back_button = Gtk.Button(label="Back to notifications", visible=False)
    # The shell packs these into the top bar beside the close button, in shell and standalone alike.
    stack.header_buttons = (refresh_button, settings_button, back_button)
    message = Gtk.Label(label="Reading household notifications…", xalign=0, wrap=True)
    message.add_css_class("dim-label")
    inbox.append(message)
    summary = Gtk.Label(xalign=0, wrap=True, visible=False)
    summary.add_css_class("dim-label")
    inbox.append(summary)
    listing = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
    inbox.append(listing)
    gateway = _is_gateway()
    device = {"hometv": "TV", "homesi": "HomeSI"}.get(_profile(), "device")
    trust_action = {"busy": False, "message": ""}

    def resolved_icon(*names: str) -> str:
        display = stack.get_display()
        theme = Gtk.IconTheme.get_for_display(display)
        for name in names:
            resolved = resolve_icon_name(display, name)
            if theme.has_icon(resolved):
                return resolved
        return resolve_icon_name(display, PLUG["icon"])

    def prose(text: str, style: str = "") -> Any:
        label = Gtk.Label(label=text, xalign=0, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, selectable=False)
        if style:
            label.add_css_class(style)
        return label

    def action_button(label: str, *, primary: bool = False) -> Any:
        button = Gtk.Button(label=label)
        if primary:
            button.add_css_class("suggested-action")
            button.add_css_class("pill")
        else:
            button.add_css_class("flat")
        return button

    def make_card(title: str, body: str, icons: tuple[str, ...]) -> tuple[Any, Any, Any]:
        card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        card.add_css_class("card")
        inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12, hexpand=True)
        for edge in ("top", "bottom", "start", "end"):
            getattr(inner, f"set_margin_{edge}")(12)
        card.append(inner)
        image = Gtk.Image.new_from_icon_name(resolved_icon(*icons))
        image.set_pixel_size(36)
        image.set_valign(Gtk.Align.START)
        image.add_css_class("dim-label")
        inner.append(image)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, hexpand=True)
        inner.append(content)
        heading = prose(title, "heading")
        content.append(heading)
        if body:
            content.append(prose(body))
        return card, inner, content

    def go_to_updates(_button: Any) -> None:
        if open_plug is not None:
            open_plug("harmonia-updates")

    def add_updates_action(card: Any, inner: Any, label: str) -> None:
        button = action_button(label, primary=True)
        button.set_valign(Gtk.Align.CENTER)
        button.connect("clicked", go_to_updates)
        inner.append(button)
        card.set_cursor_from_name("pointer")
        click = Gtk.GestureClick(button=1, propagation_phase=Gtk.PropagationPhase.CAPTURE)

        def hits_card(x: float, y: float) -> bool:
            target = card.pick(x, y, Gtk.PickFlags.DEFAULT)
            return target is not None and target != button and not target.is_ancestor(button)

        def pressed(gesture: Any, _count: int, x: float, y: float) -> None:
            # The CTA owns its sequence; it must never also trigger the card.
            if not hits_card(x, y):
                gesture.set_state(Gtk.EventSequenceState.DENIED)

        def released(_gesture: Any, count: int, x: float, y: float) -> None:
            if count == 1 and hits_card(x, y):
                go_to_updates(card)

        click.connect("pressed", pressed)
        click.connect("released", released)
        card.add_controller(click)

    def prompt_pin() -> str | None:
        return GATE.prompt_pin(stack, "Enter your PIN to confirm this change.")

    def action_column(item: dict[str, Any]) -> Any:
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, valign=Gtk.Align.CENTER)
        status = Gtk.Label(xalign=1, wrap=True, visible=False, max_width_chars=24)
        status.add_css_class("dim-label")
        buttons = []

        def finish(receipt: dict[str, Any] | None, error: str) -> bool:
            if receipt is not None and _receipt_ok(receipt):
                status.set_visible(False)
                refresh()
                return False
            status.set_text(error or _refusal(receipt or {}))
            status.set_visible(True)
            for button in buttons:
                button.set_sensitive(True)
            return False

        def act(_button: Any, verb: str) -> None:
            for button in buttons:
                button.set_sensitive(False)
            status.set_visible(False)

            def run() -> None:
                try:
                    if verb == "pair-yes" and item.get("act"):
                        from .backups import _size
                        GLib.idle_add(finish, _run_pair_yes(item, lambda message: GATE.pin_check(
                            stack, message), prompt_pin,
                            lambda candidates: choose_drive(stack, candidates, _size)), "")
                        return
                    GLib.idle_add(finish, _run_action(item["id"], verb, prompt_pin), "")
                except Exception as error:  # every failure re-enables the card
                    GLib.idle_add(finish, None, str(error) or "The system service is unavailable")

            threading.Thread(target=run, daemon=True).start()

        for action in item["actions"] if gateway else ():
            button = action_button(action["label"], primary=action["verb"] == "accept")
            button.connect("clicked", act, action["verb"])
            buttons.append(button)
            column.append(button)
        if item.get("act"):
            button = action_button(item["act"]["label"], primary=True)
            button.connect("clicked", act, "pair-yes")
            buttons.append(button)
            column.append(button)
        column.append(status)
        return column

    def render(model: dict[str, Any]) -> None:
        problem = model["message"] if model["state"] in ("unavailable", "refused") else ""
        message.set_text(problem)
        message.set_visible(bool(problem))
        pending = model["pending_count"] or 0
        summary.set_label("1 item needs your attention" if pending == 1 else f"{pending} items need your attention")
        summary.set_visible(pending > 0)
        child = listing.get_first_child()
        while child is not None:
            following = child.get_next_sibling()
            listing.remove(child)
            child = following
        trust = model.get("trust")
        if trust is not None and _trust_pending(trust):
            card, inner, _ = make_card(
                "HomeServer trust",
                f"Let this {device} open your HomeServer's apps and pages securely, without browser security warnings.",
                ("security-high-symbolic", "security-medium-symbolic", "changes-prevent-symbolic"),
            )
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, valign=Gtk.Align.CENTER)
            renew = trust["state"] == "renew"
            button = action_button("Renew Trust" if renew else "Trust HomeServer", primary=True)
            button.set_sensitive(not trust_action["busy"])
            column.append(button)
            notice = Gtk.Label(label=trust_action["message"], xalign=1, wrap=True, max_width_chars=24,
                               visible=bool(trust_action["message"]))
            notice.add_css_class("warning")
            column.append(notice)

            def pressed(_button: Any) -> None:
                if trust_action["busy"]:
                    return
                trust_action["busy"] = True
                trust_action["message"] = ""
                button.set_sensitive(False)
                notice.set_text("Updating trust…")
                notice.set_visible(True)

                def complete(updated: dict[str, Any], failure: str) -> bool:
                    trust_action["busy"] = False
                    trust_action["message"] = failure
                    render(updated)
                    return False

                def run() -> None:
                    failure = _trust_fetch(trust["server"], renew, prompt_pin)
                    GLib.idle_add(complete, read_model(), failure)

                threading.Thread(target=run, daemon=True).start()

            button.connect("clicked", pressed)
            inner.append(column)
            listing.append(card)

        diffs = model.get("config_diffs", {}).get("count", 0)
        if diffs and not gateway:
            title = "Config change waiting for you" if diffs == 1 else f"Config changes waiting for you ({diffs})"
            body = ("An update changed a settings file you edited. Review it in Updates to keep yours or use the new version."
                    if diffs == 1 else
                    "An update changed settings files you edited. Review them in Updates to keep yours or use the new versions.")
            card, inner, _ = make_card(title, body, ("document-edit-symbolic", "emblem-system-symbolic"))
            if open_plug is not None:
                add_updates_action(card, inner, "Review in Updates ›")
            listing.append(card)

        own_mac = model.get("own_mac", "")
        for item in model["notifications"]:
            updates_action = not gateway and item["kind"] == "update-available" and open_plug is not None
            if item["kind"] == "update-available":
                icons = ("software-update-available-symbolic",)
            elif item.get("act") or item["kind"] == "backup-box-pairing":
                icons = ("drive-harddisk-usb-symbolic", "drive-removable-media-symbolic")
            else:
                icons = (PLUG["icon"],)
            card, inner, content = make_card(item["title"], item["body"], icons)
            color_class = {"red": "error", "amber": "warning", "blue": "accent"}.get(item["color"])
            if color_class:
                content.get_first_child().add_css_class(color_class)
            hostname = item["hostname"]
            if own_mac and item["mac"].lower() == own_mac:
                sender = f"This {device}"
            else:
                is_address = re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", hostname)
                sender = hostname if hostname and not is_address else "Household device"
            details = [sender, _posted_label(item["posted_at"])]
            if item["count"] > 1:
                details.append(f"{item['count']} times")
            detail = prose(" · ".join(filter(None, details)), "dim-label")
            if item["ipv4"]:
                detail.set_tooltip_text(item["ipv4"])
            content.append(detail)
            if item["names"]:
                content.append(prose("Names: " + ", ".join(item["names"])))
            if item["status"]:
                content.append(prose(item["status"], "dim-label"))
            if updates_action:
                add_updates_action(card, inner, "Open Updates ›")
            elif item.get("act") or (gateway and item["actions"]):
                inner.append(action_column(item))
            elif item["instruction"]:
                content.append(prose(item["instruction"], "dim-label"))
            listing.append(card)

        empty = model["state"] == "empty" and listing.get_first_child() is None
        listing.set_vexpand(empty)
        if empty:
            status_page = Adw.StatusPage(title="All caught up", vexpand=True,
                icon_name=resolved_icon("emblem-ok-symbolic", "object-select-symbolic"),
                description=f"We'll let you know when something on this {device} or your HomeServer needs you.")
            if open_plug is not None:
                check_button = action_button("Check for updates")
                check_button.set_halign(Gtk.Align.CENTER)
                check_button.connect("clicked", go_to_updates)
                status_page.set_child(check_button)
            listing.append(status_page)
        if on_model is not None:
            on_model(model)

    refresh = _watch(page, render)
    refresh_button.connect("clicked", refresh)

    def show_inbox(_button: Any) -> None:
        stack.set_visible_child_name("inbox")
        back_button.set_visible(False)
        refresh_button.set_visible(True)
        settings_button.set_visible(True)

    def show_settings(_button: Any) -> None:
        if stack.get_child_by_name("settings") is None:
            stack.add_named(build_settings_widget(PLUG, "notifications", "", SPECS), "settings")
        stack.set_visible_child_name("settings")
        refresh_button.set_visible(False)
        settings_button.set_visible(False)
        back_button.set_visible(True)

    back_button.connect("clicked", show_inbox)
    settings_button.connect("clicked", show_settings)
    return stack
