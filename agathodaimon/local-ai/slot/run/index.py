"""Launch the configured engine for one local AI model slot."""
from agathodaimon.lib.local_ai import main as _main


def main(argv=None):
    return _main("slot/run", argv)