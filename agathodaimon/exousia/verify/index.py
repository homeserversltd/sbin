#!/usr/bin/env python3
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).parents[3]))

from agathodaimon.exousia._common import run


def main(argv=None):
    return run('verify', list(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    raise SystemExit(main())
