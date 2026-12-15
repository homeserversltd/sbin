"""Enable and start the update timer."""
from agathodaimon.update.service._common import main_on


def main(argv=None):
    return main_on(argv)


if __name__ == "__main__":
    raise SystemExit(main())
