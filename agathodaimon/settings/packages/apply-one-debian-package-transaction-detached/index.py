"""Start one Debian package transaction in a detached worker."""
from agathodaimon.settings.packages._common import main as _main


def main(argv=None):
    return _main("apply")
