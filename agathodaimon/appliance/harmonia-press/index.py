"""Bounded, root-only Harmonia invocation band."""
from __future__ import annotations

from typing import Sequence

from agathodaimon._nidus import harmonia_band
from agathodaimon._nidus.harmonia_band import _HARMONIA, _IDENTIFIER, _PROFILE_INDEX


def _allowed_argv(argv: list[str]) -> bool:
    if not argv or argv[0] != _HARMONIA:
        return False
    args = argv[1:]
    if args[:1] == ["update"]:
        options_start = 2 if args[1:2] in (["--apply"], ["--check"]) else 1
        return harmonia_band._allowed_update_options(args[options_start:])
    if args == ["interactable", "list", "--json"]:
        return True
    if len(args) == 3 and args[:2] == ["interactable", "run"]:
        return _IDENTIFIER.fullmatch(args[2]) is not None
    if len(args) == 3 and args[:2] in (["interactable", "silence"], ["interactable", "unsilence"]):
        return _IDENTIFIER.fullmatch(args[2]) is not None
    if len(args) >= 4 and args[0] == "update-module":
        if (
            _PROFILE_INDEX.fullmatch(args[1]) is None
            or args[2] != "--module"
            or _IDENTIFIER.fullmatch(args[3]) is None
        ):
            return False
        options_start = 5 if args[4:5] == ["--apply"] else 4
        return harmonia_band._allowed_update_options(args[options_start:])
    return False


def main(argv: Sequence[str] | None = None) -> int:
    del argv
    return harmonia_band.main(_allowed_argv)


if __name__ == "__main__":
    raise SystemExit(main())
