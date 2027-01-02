"""Read owner input settings and apply input changes on Sway only."""
from __future__ import annotations

import os
from typing import Any

from agathodaimon._nidus.refusal import named_signal
from agathodaimon._nidus.write import WriteError
from agathodaimon.settings import _parity, _shared, _sway_overrides


_SWAY_FIELDS = set(_shared.FIELDS["input"]) - {"keyboard_layout", "keyboard_variant", "key_repeat", "repeat_delay_ms", "repeat_interval_ms"}


def read_values() -> dict[str, Any]:
    selected = _parity.backends.select_backend()
    if not selected:
        raise ValueError("unsupported:" + _shared.SWAY_SESSION_UNAVAILABLE)
    values, sources, devices = _parity.sway_input_values(selected)
    return {"values": values, "sources": sources, "devices": devices,
            "base": str(_shared.home() / ".config/sway/conf.d/input.conf"),
            "override": str(_sway_overrides.path())}


def apply_changes(changes: dict[str, Any]) -> dict[str, Any]:
    selected = _parity.backends.select_backend()
    if not selected:
        raise ValueError("unsupported:" + _shared.SWAY_SESSION_UNAVAILABLE)
    if not changes:
        raise ValueError("no-fields-supplied")
    if changes.keys() - _SWAY_FIELDS:
        raise ValueError("unsupported:sway-input-field")

    # Validate all fields before opening the one file transaction.
    blocks = {field: _parity.input_block(field, value) for field, value in changes.items()}
    receipt = _shared.Receipt("input", list(changes))
    dry_run = os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") == "1"
    scroll_fields = {"scroll_factor", "touchpad_scroll_factor"}
    scroll_commands = [block[2][0].strip() for field, block in blocks.items() if field in scroll_fields]

    def reload():
        if dry_run:
            receipt.commands.append({"argv": ["swaymsg", "reload"], "dryRun": True})
        else:
            _parity._sway_reload(receipt)

    def apply_scroll():
        for scroll_command in scroll_commands:
            if dry_run:
                receipt.commands.append({"argv": ["swaymsg", *scroll_command.split()], "dryRun": True})
            else:
                _parity.sway_command(selected, scroll_command, receipt, "sway-scroll-factor-failed")

    try:
        _sway_overrides.replace_blocks(
            blocks.values(), receipt, "input-override-invalid",
            reload=reload if changes.keys() - scroll_fields else None,
            apply_live=apply_scroll if scroll_commands else None,
        )
    except WriteError as error:
        signal = named_signal(error.cause, "settings-input")
        if error.restore_errors:
            signal = "rollback-failed:" + signal
        # A scroll-only IPC failure cannot prove the live state after dispatch.
        uncertain = bool(error.restore_errors or (not dry_run and scroll_commands
                                                   and not changes.keys() - scroll_fields and receipt.commands))
        failure = receipt.finish(False, error=signal)
        raise _shared.ReceiptFailure(signal, failure["receipt"], uncertain) from error
    answer = receipt.finish(True, receipt.changed)
    if dry_run:
        answer.update(dryRun=True, commands=receipt.commands)
    return answer
