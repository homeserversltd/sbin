"""Observe Rebis posture."""
from agathodaimon.network.rebis import _core


def main(argv=None):
    return _core.main("status")
