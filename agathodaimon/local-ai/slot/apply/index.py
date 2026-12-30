"""Apply the configured state of one local AI model slot."""
from agathodaimon.lib.local_ai import main as _main


def main(argv=None):
    return _main("slot/apply", argv)