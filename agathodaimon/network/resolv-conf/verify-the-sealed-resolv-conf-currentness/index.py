"""Check whether resolv.conf agrees with the sealed resolver configuration."""
from importlib import import_module

_common = import_module("agathodaimon.network.resolv-conf._common")


def main(argv=None):
    return _common.main_for(converge=False)