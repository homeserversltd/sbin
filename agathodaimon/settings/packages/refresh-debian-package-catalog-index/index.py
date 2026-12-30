"""Refresh the Debian package catalog index."""
from agathodaimon.settings.packages._common import main as _main


def main(argv=None):
    return _main("refresh")
