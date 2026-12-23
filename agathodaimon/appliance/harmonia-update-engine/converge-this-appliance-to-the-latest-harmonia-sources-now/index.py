"""Execute only this Harmonia act through the shared band."""
from __future__ import annotations

from typing import Sequence

from agathodaimon._nidus import harmonia_band
from agathodaimon._nidus.harmonia_band import _HARMONIA


def _allowed_argv(command: list[str]) -> bool:
    return command[:3] == [_HARMONIA, "update", "--apply"] and harmonia_band._allowed_update_options(command[3:])


def main(argv: Sequence[str] | None = None) -> int:
    del argv
    return harmonia_band.main(_allowed_argv, detach=True)
