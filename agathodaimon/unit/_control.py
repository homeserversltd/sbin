"""Control a system or owner systemd unit through fixed argument vectors."""
from __future__ import annotations

from agathodaimon._nidus import unit as _unit
from agathodaimon._nidus.unit import ACTIONS, PROPERTIES, UNIT

OWNER = "owner"  # Same owner identity as console/restart.


def _scope_guard(action, unit, scope):
    if scope == "hermes" and (unit != "hermes-dashboard.service" or action != "restart"):
        return "hermes-scope-not-permitted"
    return None


def control(action, unit, scope, deadline_seconds=30, *, planned=False):
    return _unit.control(action, unit, scope, deadline_seconds, planned=planned,
                         allowed_scopes=("system", "owner", "hermes"), scope_guard=_scope_guard)
