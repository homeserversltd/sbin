#!/usr/bin/env python3
"""Verify the supplied appliance admin PIN."""
import sys

from agathodaimon.exousia._common import run


def main(argv=None):
    return run('verify', list(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    raise SystemExit(main())
