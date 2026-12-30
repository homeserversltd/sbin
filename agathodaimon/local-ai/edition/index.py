"""Check eligibility for the requested local AI edition."""
from agathodaimon.lib.local_ai import main as _main


def main(args=None):
    return _main('edition', args)
