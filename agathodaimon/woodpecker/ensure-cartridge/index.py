"""Activate CI and seed the Forgejo release credential for one cartridge."""
from agathodaimon.woodpecker._common import main_for


def main(arguments=None):
    return main_for("ensure-cartridge", arguments)