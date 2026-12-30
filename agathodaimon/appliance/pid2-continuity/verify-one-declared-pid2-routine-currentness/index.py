"""Check whether one declared PID 2 routine is current without converging it."""
from importlib import import_module

_common = import_module("agathodaimon.appliance.pid2-continuity._common")


def main(argv=None):
    return _common.main_for(converge=False)