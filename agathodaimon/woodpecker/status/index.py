"""Read bounded household CI posture for one cartridge."""
from agathodaimon.woodpecker._common import main_for


def main(arguments=None):
    return main_for("status", arguments)