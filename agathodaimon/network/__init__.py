"""Typed Caduceus network staff actuators."""
from importlib import import_module

__all__ = ["DhcpError", "DhcpManager", "DnsError", "DnsManager"]


def __getattr__(name):
    # Both managers import the identity lock under this package. Do not import
    # either manager while their shared lock is loading the parent package.
    if name in __all__:
        manager = "kea_dhcp" if name.startswith("Dhcp") else "unbound_dns"
        value = getattr(import_module(f"agathodaimon.lib.{manager}.index"), name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(__all__))
