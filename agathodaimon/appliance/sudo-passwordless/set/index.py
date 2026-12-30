"""Set owner passwordless-sudo state from an envelope boolean."""
from typing import Sequence

from agathodaimon.appliance._sudo_passwordless import set_main


def main(argv: Sequence[str] | None = None) -> int:
    return set_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
