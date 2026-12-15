"""Disable and stop the update timer."""
from agathodaimon.update.service._common import main_off


def main(argv=None):
    return main_off(argv)


if __name__ == "__main__":
    raise SystemExit(main())
