"""Linker noun help and verb registration."""
from agathodaimon.linker._common import main

__all__ = ["main"]


CLI_HELP = {
    "invocation_mode": "argv",
    "usage": "agathodaimon linker --help",
    "argv": [],
    "requires": [],
}
