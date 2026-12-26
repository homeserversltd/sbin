"""Package door names and receipt formatting."""
from __future__ import annotations

from ._common import _refusal_signal

_BASE = "/api/v1/settings/packages/"
_SEARCH = _BASE + "search-available-debian-packages-by-query"
_LIST = _BASE + "list-installed-debian-packages-by-tier"
_DETAILS = _BASE + "read-one-debian-package-details-by-name"
_SIMULATE = _BASE + "simulate-one-debian-package-transaction-plan"
_APPLY = _BASE + "apply-one-debian-package-transaction-detached"
_STATUS = _BASE + "read-active-debian-package-transaction-status"
_REFRESH = _BASE + "refresh-debian-package-catalog-index"


def _size(kb):
    try:
        kb = float(kb or 0)
    except (TypeError, ValueError):
        return ""
    return f"{kb / 1024:.1f} MB" if abs(kb) >= 1024 else f"{kb:.0f} KB"


def _reason(receipt, fallback):
    signal = _refusal_signal(receipt) if isinstance(receipt, dict) else ""
    return {
        "protected-os-spine-refused": "This change would remove or downgrade protected system software.",
        "harmonia-conflict-wall-refused": "This change would delete settings managed by the system.",
        "apt-simulation-broken": "This change would leave some packages without software they need.",
        "package-transaction-busy": "Another package task is already running.",
    }.get(signal, fallback)


def _task_status(receipt):
    return {"running": "Task in progress…", "succeeded": "Task completed.",
            "failed": "The package task failed.", "idle": "No package task is running."}.get(
        receipt.get("state"), "Task status is unavailable.")
