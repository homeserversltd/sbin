"""Set game-provider keys through stdin only."""
from typing import Sequence

from agathodaimon.games._provider_keys import set_main


def main(argv: Sequence[str] | None = None) -> int:
    return set_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
