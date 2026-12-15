"""Observe the update timer."""
from agathodaimon.update.service._common import main_status


def main(argv=None):
    return main_status(argv)


if __name__ == "__main__":
    raise SystemExit(main())
