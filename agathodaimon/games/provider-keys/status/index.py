"""Read game-provider key presence without values."""
from typing import Sequence

from agathodaimon.games._provider_keys import status_main


def main(argv: Sequence[str] | None = None) -> int:
    return status_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
