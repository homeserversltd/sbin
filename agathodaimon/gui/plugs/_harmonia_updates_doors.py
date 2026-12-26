"""Update plug metadata, doors and attended requests."""
from __future__ import annotations

from typing import Any, Callable
from ._attendance import GATE, PIN_REFUSALS
from ._common import _read_gate_status, _receipt_ok, _refusal_signal, _request, _settings_request
from ._harmonia_updates_format import _receipt_error

PLUG = {
    "id": "harmonia-updates",
    "title": "Updates",
    "icon": "software-update-available-symbolic",
    "order": 10,
    "parent": None,
}

STATUS_DOOR = "/api/v1/appliance/harmonia-update-engine/read-the-harmonia-update-profile-state-and-route-presence"
TIMER_DOOR = "/api/v1/update/service/status"
TIMER_TOGGLE_DOOR = "/api/v1/update/service/toggle"
SCHEDULE_DOOR = "/api/v1/update/schedule"
LEDGER_DOOR = "/api/v1/appliance/hyalos-appliance-log/list-one-page-of-the-appliance-log-by-its-offset-and-limit"
CHECK_DOOR = "/api/v1/appliance/harmonia-update-engine/verify-whether-a-harmonia-update-is-available-and-record-the-check"
UPDATE_DOOR = "/api/v1/appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now"
MODULES_DOOR = "/api/v1/appliance/harmonia-module-profile/list-all-modules-with-enabled-state-and-metadata"
MODULE_TOGGLE_DOOR = "/api/v1/appliance/harmonia-module-profile/set-one-module-enabled-state-by-its-id"
MODULE_MODE_DOOR = "/api/v1/update/module-mode"
HISTORY_DOOR = "/api/v1/appliance/harmonia-update-engine/list-every-harmonia-update-history-entry"
HEADLINE_DOOR = "/api/v1/appliance/harmonia-update-engine/read-the-update-headline-from-the-pending-interactable-files-and-the-last-run"
INTERACTABLES_DOOR = "/api/v1/appliance/harmonia-pending-interactables/list-every-pending-harmonia-interactable"
INTERACTABLE_RUN_DOOR = "/api/v1/appliance/harmonia-pending-interactables/run-one-pending-harmonia-interactable-by-its-id"
INTERACTABLE_SILENCE_DOOR = "/api/v1/appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-on-by-its-id"
INTERACTABLE_UNSILENCE_DOOR = "/api/v1/appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-off-by-its-id"
STATUS_SCHEMA = "caduceus.update.status.v1"
HISTORY_SCHEMA = "caduceus.update.history.v1"
UPDATE_POLL_MS = 3_000
UPDATE_WATCH_SECONDS = 30 * 60


def _matches_read_schema(receipt: Any, former: str, path: str) -> bool:
    if not isinstance(receipt, dict):
        return False
    schema = receipt.get("schema")
    if schema == former:
        return True
    if schema != "caduceus.staff.receipt.v1":
        return False
    noun, separator, verb = path.removeprefix("/api/v1/").rpartition("/")
    if not separator:
        noun, verb = verb, ""
    stop = receipt.get("stop")
    return isinstance(stop, dict) and stop.get("noun") == noun and stop.get("verb") == verb


def _attended_request(path: str, payload: dict[str, Any] | None,
                      prompt: Callable[[], str | None], *, precheck: bool = False,
                      flat: bool = False) -> dict[str, Any]:
    if precheck:
        gate = _read_gate_status()
        pin_state = gate.get("pin")
        if not isinstance(pin_state, dict) or type(pin_state.get("pin_required")) is not bool:
            raise RuntimeError("PIN switch unavailable")
        if pin_state["pin_required"] and not GATE.attendance:
            GATE.ask(prompt)
    def post() -> dict[str, Any]:
        return _settings_request(path, payload if payload is not None else {}) if flat else _request(
            path, "POST", payload, headers=GATE.headers())

    receipt = post()
    if not _receipt_ok(receipt) and _refusal_signal(receipt) in PIN_REFUSALS:
        GATE.ask(prompt)
        return post()
    return receipt


def _read_door(path: str) -> dict[str, Any]:
    return _request(path) if path == TIMER_DOOR else _settings_request(path, {})


def _update_now(prompt: Callable[[], str | None]) -> dict[str, Any]:
    return _attended_request(UPDATE_DOOR, {}, prompt, flat=True)


def _interactable_action(action: str, identifier: str, prompt: Callable[[], str | None]) -> dict[str, Any]:
    path = {"run": INTERACTABLE_RUN_DOOR, "silence": INTERACTABLE_SILENCE_DOOR,
            "unsilence": INTERACTABLE_UNSILENCE_DOOR}[action]
    return _attended_request(path, {"id": identifier}, prompt, precheck=True, flat=True)


def _toggle_timer(payload: dict[str, Any] | None, prompt: Callable[[], str | None]) -> dict[str, Any]:
    return _attended_request(TIMER_TOGGLE_DOOR, payload, prompt)


def _read_safe_modules() -> set[str]:
    receipt = _settings_request(MODULE_MODE_DOOR, {})
    if not _receipt_ok(receipt):
        raise RuntimeError(_receipt_error(receipt, "Safe mode status read refused."))
    safe_modules = receipt.get("safe_modules")
    if not isinstance(safe_modules, list) or any(not isinstance(module, str) for module in safe_modules):
        raise RuntimeError("Safe mode status unavailable: safe_modules is not a list of strings.")
    return set(safe_modules)


def _set_safe_mode(identifier: str, safe: bool, prompt: Callable[[], str | None]) -> dict[str, Any]:
    payload = {"module": identifier, "mode": "safe" if safe else "developer"}
    return _attended_request(MODULE_MODE_DOOR, payload, prompt, flat=True)


def _is_core_module(item: dict[str, Any], safe_modules: set[str] | None) -> bool:
    if isinstance(item.get("in_syzygy"), bool):
        return item["in_syzygy"] or item["id"] in (safe_modules or ())
    return item["id"] in (safe_modules or ())


def _toggle_module(identifier: str, payload: dict[str, Any], prompt: Callable[[], str | None]) -> dict[str, Any]:
    body = {"id": identifier, "state": "on" if payload["enabled"] else "off"}
    return _attended_request(MODULE_TOGGLE_DOOR, body, prompt, flat=True)


def _has_history(receipt: Any) -> bool:
    return (
        _matches_read_schema(receipt, HISTORY_SCHEMA, HISTORY_DOOR)
        and receipt.get("ok") is True
        and isinstance(receipt.get("runs"), list)
    )
