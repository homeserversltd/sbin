"""Execute only this Harmonia act through the shared band."""
from __future__ import annotations

from typing import Sequence

from agathodaimon.lib import harmonia_band
from agathodaimon.lib.harmonia_band import _HARMONIA, _IDENTIFIER, _PROFILE_INDEX


def _allowed_argv(command: list[str]) -> bool:
    return (command == [_HARMONIA, "interactable", "list", "--json"])


def main(argv: Sequence[str] | None = None) -> int:
    del argv
    return harmonia_band.main(_allowed_argv)
