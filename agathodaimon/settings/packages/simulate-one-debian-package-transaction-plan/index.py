"""Show the planned Debian package changes without applying them."""
from agathodaimon.settings.packages._common import main as _main


def main(argv=None):
    return _main("simulate")
