"""Read owner passwordless-sudo fragment presence."""
from typing import Sequence

from agathodaimon.appliance._sudo_passwordless import read_main


def main(argv: Sequence[str] | None = None) -> int:
    return read_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
