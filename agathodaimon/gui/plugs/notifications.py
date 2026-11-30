"""Household inbox and notification settings, through this device's Caduceus."""
from __future__ import annotations

import json
import re

from pathlib import Path
from datetime import datetime, timedelta, timezone
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable
from agathodaimon.carapace import normalize_profile

from ._attendance import GATE, PIN_REFUSALS
from . import _common
from ._common import CADUCEUS_URL, _receipt_ok, _refusal_signal, build_settings_widget

PLUG = {"id": "notifications", "title": "Notifications", "icon": "preferences-system-notifications-symbolic", "order": 5, "parent": None}
NOTIFICATIONS_DOOR = "/api/v1/notifications"
_PENDING_NOTIFICATIONS_DOOR = (
    "/api/v1/appliance/household-notification-ledger/"
    "list-the-pending-household-notifications-by-reading-the-ledger-or-asking-the-gateway"
)
_HOUSE_CA_STATUS_DOOR = "/api/v1/network/house-ca/status-the-house-ca-root-and-leaf-certificates-and-their-validity"
_PAIR_YES_DOOR = ("/api/v1/storage/backup-box-pairing/"
                  "admit-the-homeserver-ask-to-hold-a-backup-drive-on-this-box-checking-the-drive-first")
SCHEMA_ID = "caduceus.notifications.v1"
SCHEMA_DOOR = f"/api/v1/schema/{SCHEMA_ID}"

GUEST_INSTRUCTION = "Accept this from your HomeServer in Admin Mode"
GATEWAY_INSTRUCTION = "Act on this from your HomeServer in Admin Mode"
# A link-up door answers this when its attendance is absent or stale; it asks the PIN like the rest.
ADMIN_REFUSALS = PIN_REFUSALS | {"link-up-admin-required"}
SPECS = [
    {"field": "enabled", "title": "Notifications enabled", "kind": "switch"},
    {"field": "do_not_disturb", "title": "Do not disturb", "kind": "switch"},
    {"field": "show_banners", "title": "Show banners", "kind": "switch"},
    {"field": "show_on_lock_screen", "title": "Show on lock screen", "kind": "switch"},
    {"field": "sound_enabled", "title": "Notification sounds", "kind": "switch"},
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


def _fold(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fold only rows with a known kind and body; keep newest row's fields."""
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    folded = []
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    for item in sorted(items, key=lambda row: _posted_datetime(row["posted_at"]) or oldest, reverse=True):
        identity = item["mac"] or item["hostname"]
        key = (item["kind"], identity.casefold(), item["state"])
        if item["kind"] and identity and key in groups:
            groups[key]["count"] += 1
            continue
        item["count"] = 1
        folded.append(item)
        if item["kind"] and identity:
            groups[key] = item
    return folded


def _get_json(path: str, base: str = CADUCEUS_URL) -> tuple[int, dict[str, Any] | None]:
    request = urllib.request.Request(base + path, headers={"Accept": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(request, timeout=4)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        status = response.code
        # Older profiles can answer an absent door with an HTML 404.
        if status in (404, 405, 501):
            return status, None
        limit = 16 * 1024 * 1024 if path == "/api/v1/ruyi" else 256 * 1024
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("response too large")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("response is not an object")
    return status, value


def _post_json(path: str, payload: dict[str, Any], base: str = CADUCEUS_URL) -> tuple[int, dict[str, Any] | None]:
    request = urllib.request.Request(
        base + path, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(request, timeout=4)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        status = response.code
        if status in (404, 405, 501):
            return status, None
        raw = response.read(256 * 1024 + 1)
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
        "backup-pair-drive-choice-required": "More than one drive is plugged in. Unplug the ones you do not want to use, then press Yes.",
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
        status, receipt = _get_json("/api/v1/ruyi?seat=1", CADUCEUS_URL)
        if status != 200 or not receipt or receipt.get("ok") is not True or receipt.get("service") != "caduceus":
            return ""
        seat = receipt.get("seat")
        mac = seat.get("mac") if isinstance(seat, dict) else None
        return mac if isinstance(mac, str) and re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) else ""
    except (OSError, ValueError, urllib.error.URLError):
        return ""


def _read_notifications_model() -> dict[str, Any]:
    """Transient, guest-only projection; missing doors are quiet, failed reads are not."""
    model: dict[str, Any] = {
        "state": "unavailable", "pending_count": None, "notifications": [],
        "message": "Notifications are unavailable. Try again.", "admin_mode": False,
    }
    try:
        status, receipt = _post_json(_PENDING_NOTIFICATIONS_DOOR, {})
        noun, verb = _PENDING_NOTIFICATIONS_DOOR.removeprefix("/api/v1/").rsplit("/", 1)
        stop = receipt.get("stop") if receipt is not None else None
        matches = (receipt is not None and receipt.get("schema") == "caduceus.staff.receipt.v1"
                   and isinstance(stop, dict) and stop.get("noun") == noun and stop.get("verb") == verb)
        if status in (404, 405, 501):
            model.update(state="empty", pending_count=0, message="No household notifications.")
            return model
        if status >= 400 or (receipt is not None and receipt.get("ok") is False):
            model.update(state="refused", message=_refusal(receipt or {}))
            return model
        if receipt is None or not matches:
            return model
        values = receipt.get("notifications")
        if values is None:
            values = []
        if not isinstance(values, list):
            return model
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
            source = list(dict.fromkeys(filter(None, (hostname, ipv4))))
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
                "from": " · ".join(source) or "Household device",
                "names": names, "actions": actions,
                "status": {"pending": "Waiting", "accepted": "Accepted", "dismissed": "Dismissed", "expired": "Expired"}.get(state, ""),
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
            items.append(item)
        count = sum(isinstance(item, dict) and item.get("state") == "pending" for item in values)
        model.update(state="ready" if items else "empty", pending_count=count, notifications=_fold(items),
                     message="" if items else "No household notifications.")
    except (OSError, ValueError, urllib.error.URLError):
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
        if not matches(status, remote, _HOUSE_CA_STATUS_DOOR) or remote is None or "ca_fingerprint" not in remote:
            status, remote = _get_json("/api/v1/cert/status", server_base)
        if status >= 400 or not remote or remote.get("ok") is False:
            return trust
        served = _text(remote.get("ca_fingerprint"))
        if not served:
            return trust
        trust["gateway_fingerprint"] = served
        recorded = trust["fingerprint"]
        if recorded and recorded.casefold() != served.casefold():
            trust.update(state="renew", message="HomeServer trust needs to be renewed.")
        elif own.get("bundle_installed") is not True or own.get("browser_trust", True) is False or not recorded:
            trust.update(state="accept", message="Accept HomeServer trust on this device.")
        else:
            trust.update(state="trusted", message="Trusted")
    except (OSError, ValueError, TypeError, urllib.error.URLError):
        pass
    return trust


def read_model() -> dict[str, Any]:
    model = _read_notifications_model()
    trust = _read_trust()
    model["trust"] = trust
    if trust and trust["state"] in ("accept", "renew"):
        model["pending_count"] = (model["pending_count"] or 0) + 1
    return model


def _trust_fetch(server: str, renew: bool, prompt: Callable[[], str | None]) -> str:
    def post() -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(
            CADUCEUS_URL + "/api/v1/network/house-ca/install-the-house-ca-trust-bundle-fetched-from-a-named-peer-by-its-server",
            data=json.dumps({"server": server, "platform": "linux", "renew": renew}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json", **GATE.headers()}, method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            response = opener.open(request, timeout=330)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.code
            raw = response.read(256 * 1024 + 1)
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
        signal = _text(receipt.get("firstMissingSignal", receipt.get("first_missing_signal")))
        if signal and signal != "none":
            return "Could not update trust: " + signal.replace("-", " ").replace("_", " ") + "."
    except RuntimeError as error:
        return str(error)
    except (OSError, ValueError, urllib.error.URLError):
        pass
    return "Could not update HomeServer trust. Try again."


def _profile() -> str:
    try:
        return normalize_profile(json.loads(Path("/etc/appliance/profile.json").read_text(encoding="utf-8")).get("profile", ""))
    except (OSError, ValueError, AttributeError):
        return ""


def _is_gateway() -> bool:
    """Notification actions are answered only by the HomeServer's own Caduceus."""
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
        request = urllib.request.Request(
            CADUCEUS_URL + path, data=data, method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", **GATE.headers()})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            response = opener.open(request, timeout=120)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.code
            raw = response.read(256 * 1024)
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as error:
            raise RuntimeError("Caduceus returned an unreadable receipt") from error
        if not isinstance(value, dict):
            raise RuntimeError("Caduceus returned an invalid receipt")
        return status, value

    try:
        _, receipt = _attended(post, prompt)
    except RuntimeError:
        raise
    except Exception as error:
        raise RuntimeError("Caduceus is unavailable") from error
    return receipt


def _run_pair_yes(item: dict[str, Any], confirm_erase: Callable[[str], bool],
                  prompt: Callable[[], str | None]) -> dict[str, Any]:
    body = dict(item["act"]["fields"])

    def post() -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(
            CADUCEUS_URL + _PAIR_YES_DOOR, data=json.dumps(body).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", **GATE.headers()})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            response = opener.open(request, timeout=120)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.code
            raw = response.read(256 * 1024)
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as error:
            raise RuntimeError("Caduceus returned an unreadable receipt") from error
        if not isinstance(value, dict):
            raise RuntimeError("Caduceus returned an invalid receipt")
        return status, value

    _, receipt = _attended(post, prompt)
    message = {
        "nas-drive-not-blank": "This drive holds files. Erase it and use it as your backup drive?",
        "backup-pair-drive-needs-format": "This drive will be formatted for your backup. Format it?",
    }.get(_refusal_signal(receipt))
    if message and confirm_erase(message):
        body["flash"] = True
        _, receipt = _attended(post, prompt)
    return receipt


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
    from gi.repository import Gtk

    button = Gtk.Button(tooltip_text="Notifications")
    line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    line.append(Gtk.Image.new_from_icon_name(PLUG["icon"]))
    count = Gtk.Label(label="…")
    line.append(count)
    button.set_child(line)

    def render(model: dict[str, Any]) -> None:
        pending = model["pending_count"]
        count.set_text(str(pending) if pending is not None else "?")
        button.set_tooltip_text(f"Notifications: {pending} waiting" if pending is not None else model["message"])

    refresh = _watch(button, render)

    def clicked(_button: Any) -> None:
        refresh()
        activate()

    button.connect("clicked", clicked)
    return button, render


def build_widget(on_model: Callable[[dict[str, Any]], None] | None = None) -> Any:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk

    stack = Gtk.Stack(hexpand=True, vexpand=True)
    page = Adw.PreferencesPage()
    stack.add_named(page, "inbox")
    group = Adw.PreferencesGroup()
    page.add(group)
    refresh_button = Gtk.Button(label="Refresh")
    settings_button = Gtk.Button(label="Notification settings")
    back_button = Gtk.Button(label="Back to notifications", visible=False)
    # The shell packs these into the top bar beside the close button, in shell and standalone alike.
    stack.header_buttons = (refresh_button, settings_button, back_button)
    message = Gtk.Label(label="Reading household notifications…", xalign=0, wrap=True)
    group.add(message)
    listing = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    group.add(listing)
    gateway = _is_gateway()
    trust_action = {"busy": False, "message": ""}
    alive = {"value": False}
    active_dialog: dict[str, Any] = {}
    stack.connect("map", lambda _widget: alive.update(value=True))

    def unmapped(_widget: Any) -> None:
        alive["value"] = False
        dialog = active_dialog.get("dialog")
        if dialog is not None:
            dialog.close()

    stack.connect("unmap", unmapped)

    def prompt_pin() -> str | None:
        done = threading.Event()
        answer: list[str | None] = [None]

        def show() -> bool:
            try:
                return present()
            except Exception:
                done.set()
                return False

        def present() -> bool:
            if not alive["value"]:
                done.set()
                return False
            dialog = Adw.AlertDialog(heading="Appliance PIN", body="Enter your PIN to enter Admin Mode.")
            entry = Gtk.PasswordEntry()
            entry.set_show_peek_icon(False)
            dialog.set_extra_child(entry)
            dialog.add_response("cancel", "Cancel")
            dialog.add_response("continue", "Continue")
            dialog.set_default_response("continue")
            dialog.set_close_response("cancel")
            active_dialog["dialog"] = dialog

            def responded(_dialog: Any, response: str) -> None:
                if response == "continue":
                    answer[0] = entry.get_text()
                entry.set_text("")
                active_dialog.clear()
                done.set()

            dialog.connect("response", responded)
            def activate(_entry: Any) -> None:
                dialog.emit("response", "continue")
                dialog.close()

            entry.connect("activate", activate)
            dialog.present(stack)
            entry.grab_focus()
            return False

        GLib.idle_add(show)
        done.wait()
        return answer.pop()

    def action_column(item: dict[str, Any]) -> Any:
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, valign=Gtk.Align.CENTER)
        status = Gtk.Label(xalign=1, wrap=True, visible=False, max_width_chars=24)
        status.add_css_class("dim-label")
        buttons = []
        pair_buttons = []

        def finish(receipt: dict[str, Any] | None, error: str) -> bool:
            if receipt is not None and _receipt_ok(receipt):
                status.set_visible(False)
                refresh()
                return False
            status.set_text(error or _refusal(receipt or {}))
            status.set_visible(True)
            for button in buttons:
                button.set_sensitive(gateway)
            for button in pair_buttons:
                button.set_sensitive(True)
            return False

        def act(_button: Any, verb: str) -> None:
            for button in buttons:
                button.set_sensitive(False)
            status.set_visible(False)

            def run() -> None:
                try:
                    if verb == "pair-yes" and item.get("act"):
                        GLib.idle_add(finish, _run_pair_yes(item, lambda message: GATE.pin_check(
                            stack, message), prompt_pin), "")
                        return
                    GLib.idle_add(finish, _run_action(item["id"], verb, prompt_pin), "")
                except Exception as error:  # every failure re-enables the card
                    GLib.idle_add(finish, None, str(error) or "Caduceus is unavailable")

            threading.Thread(target=run, daemon=True).start()

        for action in item["actions"]:
            button = Gtk.Button(label=action["label"])
            if action["verb"] == "accept":
                button.add_css_class("suggested-action")
            button.connect("clicked", act, action["verb"])
            if not gateway:
                button.set_sensitive(False)
                button.set_tooltip_text(GATEWAY_INSTRUCTION)
            buttons.append(button)
            column.append(button)
        if buttons and not gateway:
            status.set_text(GATEWAY_INSTRUCTION)
            status.set_visible(True)
        if item.get("act"):
            button = Gtk.Button(label=item["act"]["label"])
            button.connect("clicked", act, "pair-yes")
            pair_buttons.append(button)
            buttons.append(button)
            column.append(button)
        column.append(status)
        return column

    def render(model: dict[str, Any]) -> None:
        message.set_text(model["message"])
        message.set_visible(bool(model["message"]))
        child = listing.get_first_child()
        while child is not None:
            following = child.get_next_sibling()
            listing.remove(child)
            child = following
        trust = model.get("trust")
        if trust is not None and trust["state"] in ("accept", "renew"):
            card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            card.add_css_class("card")
            content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, hexpand=True)
            for edge in ("top", "bottom", "start"):
                getattr(content, f"set_margin_{edge}")(12)
            card.append(content)
            title = Gtk.Label(label="HomeServer trust", xalign=0, wrap=True)
            title.add_css_class("heading")
            content.append(title)
            state_label = Gtk.Label(label=trust["message"], xalign=0, wrap=True)
            state_label.add_css_class("accent" if trust["state"] == "trusted" else "warning")
            content.append(state_label)
            device = "TV" if _profile() == "hometv" else "device"
            description = {
                "accept": f"Let this {device} open your HomeServer's apps and pages securely, without browser security warnings.",
                "renew": f"Let this {device} open your HomeServer's apps and pages securely, without browser security warnings.",
            }.get(trust["state"])
            if description:
                label = Gtk.Label(label=description, xalign=0, wrap=True)
                label.add_css_class("dim-label")
                content.append(label)
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, valign=Gtk.Align.CENTER)
            for edge in ("top", "bottom", "end"):
                getattr(column, f"set_margin_{edge}")(12)
            if trust["state"] in ("accept", "renew"):
                button = Gtk.Button(label="Accept" if trust["state"] == "accept" else "Renew")
                button.set_sensitive(not trust_action["busy"])
                column.append(button)
                notice = Gtk.Label(label=trust_action["message"], xalign=1, wrap=True, selectable=True, max_width_chars=24)
                notice.add_css_class("warning")
                column.append(notice)

                def pressed(_button: Any) -> None:
                    if trust_action["busy"]:
                        return
                    trust_action["busy"] = True
                    trust_action["message"] = ""
                    button.set_sensitive(False)
                    notice.set_text("Updating trust…")

                    def complete(updated: dict[str, Any], failure: str) -> bool:
                        trust_action["busy"] = False
                        trust_action["message"] = failure
                        render(updated)
                        return False

                    def run() -> None:
                        failure = _trust_fetch(trust["server"], trust["state"] == "renew", prompt_pin)
                        GLib.idle_add(complete, read_model(), failure)

                    threading.Thread(target=run, daemon=True).start()

                button.connect("clicked", pressed)
            card.append(column)
            listing.append(card)
        for item in model["notifications"]:
            card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            card.add_css_class("card")
            # Left column: what the notification says. Right column: what you can do about it.
            content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, hexpand=True)
            for edge in ("top", "bottom", "start"):
                getattr(content, f"set_margin_{edge}")(12)
            card.append(content)
            title = Gtk.Label(label=item["title"], xalign=0, wrap=True, selectable=True)
            title.add_css_class("heading")
            color_class = {"red": "error", "amber": "warning", "blue": "accent"}.get(item["color"])
            if color_class:
                title.add_css_class(color_class)
            content.append(title)
            if item["body"]:
                content.append(Gtk.Label(label=item["body"], xalign=0, wrap=True, selectable=True))
            details = [item["from"], _posted_label(item["posted_at"])]
            if item["count"] > 1:
                details.append(f"{item['count']} times")
            detail = Gtk.Label(label=" · ".join(filter(None, details)), xalign=0, wrap=True, selectable=True)
            detail.add_css_class("dim-label")
            content.append(detail)
            texts = []
            if item["names"]:
                texts.append("Names: " + ", ".join(item["names"]))
            # A card with buttons carries its guidance in the action column instead.
            texts.extend(filter(None, (item["status"], "" if item["actions"] else item["instruction"])))
            for text in texts:
                content.append(Gtk.Label(label=text, xalign=0, wrap=True, selectable=True))
            actions = action_column(item)
            for edge in ("top", "bottom", "end"):
                getattr(actions, f"set_margin_{edge}")(12)
            card.append(actions)
            listing.append(card)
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
