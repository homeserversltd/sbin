"""Local AI slot staff door."""
from agathodaimon.lib.local_ai import main as _main, slot_action as select_action
from agathodaimon.lib.local_ai import slot_parameter_help


def help_extra() -> dict | None:
    parameters = slot_parameter_help()
    return {"slot_parameters": parameters} if parameters is not None else None


def main(args=None):
    return _main('slot', args)
