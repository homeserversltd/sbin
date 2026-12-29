"""Compatibility import for the shared Unbound blocklist."""
from agathodaimon.lib.unbound_dns import (
    execute_blocklist as execute,
    blocklist_status_info as status_info,
)
