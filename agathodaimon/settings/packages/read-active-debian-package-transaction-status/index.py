"""Report the status of the active Debian package transaction."""
from agathodaimon.settings.packages._common import main as _main


def main(argv=None):
    return _main("status")
