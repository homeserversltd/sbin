"""This device's manual: one icon in the settings sidebar header."""
from __future__ import annotations

import re
import sys
import threading
from typing import Any
from urllib.parse import urlsplit

from . import _common

PLUG = None
MANUAL_PAGES_DOOR = "/api/v1/appliance/appliance-docs/list-every-manual-page-with-its-reading-address"
ICON = "accessories-dictionary-symbolic"
TOOLTIP = "Open the Manual"

_reported_failures: set[tuple[str, str]] = set()
_report_lock = threading.Lock()


def _withheld(reason: str, page_key: str | None) -> tuple[None, str]:
    key = (reason, page_key if isinstance(page_key, str) else "")
    with _report_lock:
        if key not in _reported_failures:
            _reported_failures.add(key)
            print(f"manual: {reason} ({key[1]!r})", file=sys.stderr)
    return None, reason


def _safe_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = urlsplit(value)
        return parsed.scheme in ("http", "https") and bool(parsed.hostname)
    except ValueError:
        return False


def resolve_manual_url(page_key: str | None = None) -> tuple[str | None, str]:
    """Ask for this opening's address; retain neither the receipt nor its pages."""
    try:
        receipt = _common._settings_request(MANUAL_PAGES_DOOR, {}, timeout=15)
    except (RuntimeError, OSError):
        return _withheld("manual-door-unavailable", page_key)

    if not isinstance(receipt, dict):
        return _withheld("manual-receipt-invalid", page_key)
    if not _common._receipt_ok(receipt):
        signal = _common._refusal_signal(receipt)
        reason = signal if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,127}", signal) else "manual-receipt-invalid"
        return _withheld(reason, page_key)
    stop = receipt.get("stop")
    if (receipt.get("schema") != "caduceus.staff.receipt.v1"
            or not isinstance(stop, dict)
            or stop.get("noun") != "appliance/appliance-docs"
            or stop.get("verb") != "list-every-manual-page-with-its-reading-address"):
        return _withheld("manual-receipt-invalid", page_key)

    if page_key is None:
        url = receipt.get("front")
    else:
        if not isinstance(page_key, str) or not page_key:
            return _withheld("manual-page-absent", page_key)
        pages = receipt.get("pages")
        if not isinstance(pages, list):
            return _withheld("manual-receipt-invalid", page_key)
        page = next((item for item in pages if isinstance(item, dict) and item.get("page") == page_key), None)
        if page is None:
            return _withheld("manual-page-absent", page_key)
        url = page.get("url")
    if not _safe_url(url):
        return _withheld("manual-url-invalid", page_key)
    return url, "none"


def build_indicator() -> Any:
    from gi.repository import Gio, GLib, Gtk

    button = Gtk.Button(icon_name=ICON, tooltip_text=TOOLTIP)
    button.update_property([Gtk.AccessibleProperty.LABEL], [TOOLTIP])
    in_flight = False

    def launched(_source: Any, result: Any) -> None:
        try:
            Gio.AppInfo.launch_default_for_uri_finish(result)
        except GLib.Error:
            button.set_tooltip_text("Could not open the manual in your browser.")
        else:
            button.set_tooltip_text(TOOLTIP)

    def deliver(url: str | None) -> bool:
        nonlocal in_flight
        in_flight = False
        if url is None:
            button.set_tooltip_text("The manual is unavailable right now.")
        else:
            button.set_tooltip_text(TOOLTIP)
            Gio.AppInfo.launch_default_for_uri_async(
                url,
                button.get_display().get_app_launch_context(),
                None,
                launched,
            )
        return False

    def lookup() -> None:
        url, _reason = resolve_manual_url(None)
        GLib.idle_add(deliver, url)

    def clicked(_button: Any) -> None:
        nonlocal in_flight
        if in_flight:
            return
        in_flight = True
        threading.Thread(target=lookup, daemon=True).start()

    button.connect("clicked", clicked)
    return button
