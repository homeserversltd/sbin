"""Legacy sudo-passwordless hand-envelope route."""
from __future__ import annotations

from typing import Sequence

from agathodaimon.appliance import _sudo_passwordless


def requires_exousia(envelope: dict | None, remainder: list[str]) -> bool:
    return _sudo_passwordless.requires_exousia(envelope, remainder)


def main(argv: Sequence[str] | None = None) -> int:
    return _sudo_passwordless.legacy_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
