"""Set the household Woodpecker API token from stdin."""
from agathodaimon.woodpecker._common import main_for


def main(arguments=None):
    return main_for("api-token", arguments)