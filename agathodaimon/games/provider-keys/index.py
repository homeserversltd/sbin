"""Legacy provider-key route delegating to shared actions."""
from __future__ import annotations

from typing import Sequence

from agathodaimon.games import _provider_keys


def requires_exousia(envelope: dict | None, remainder: list[str]) -> bool:
    return _provider_keys.requires_exousia(envelope, remainder)


def main(argv: Sequence[str] | None = None) -> int:
    return _provider_keys.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
