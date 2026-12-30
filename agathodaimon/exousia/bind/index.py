#!/usr/bin/env python3
"""Bind the appliance credentials through the Exousia credential library."""
import sys

from agathodaimon.exousia._common import run


def main(argv=None):
    return run('bind', list(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    raise SystemExit(main())
