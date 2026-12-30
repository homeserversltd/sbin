"""The Activity pane's Hyalos requests."""
from ._attendance import ATTENDANCE_REFUSALS
from ._common_requests import _receipt_ok, _refusal_signal, _settings_request

_LOG = "/api/v1/appliance/hyalos-appliance-log/"
PAGE_DOOR = _LOG + "list-one-page-of-the-appliance-log-by-its-offset-and-limit"
PROBLEMS_DOOR = _LOG + "read-the-newest-appliance-log-lines-filtered-by-kind-organ-world-level-and-ok"
READ_LEVEL_DOOR = _LOG + "read-the-appliance-log-level"
SET_LEVEL_DOOR = _LOG + "set-the-appliance-log-level"
CLEAR_DOOR = _LOG + "clear-the-appliance-log-all-or-by-kind-and-verb"


def read_activity_page(offset: int = 0, limit: int = 10) -> dict:
    return _settings_request(PAGE_DOOR, {"offset": offset, "limit": limit, "include_routine_steps": False})


def read_problem_rows(count: int = 50) -> dict:
    return _settings_request(PROBLEMS_DOOR, {"ok": False, "count": count})


def read_recording_level() -> dict:
    return _settings_request(READ_LEVEL_DOOR, {})


def set_recording_level(level: int) -> dict:
    return _settings_request(SET_LEVEL_DOOR, {"level": level})


def clear_activity_log() -> dict:
    return _settings_request(CLEAR_DOOR, {})


def is_admin_locked(receipt: dict) -> bool:
    return not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS