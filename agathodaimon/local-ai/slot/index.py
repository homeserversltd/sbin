"""Legacy alias to local AI slot apply and run."""
from agathodaimon.lib.local_ai import main as _main, slot_action as select_action
from agathodaimon.lib.local_ai import slot_parameter_help


def help_extra() -> dict | None:
    parameters = slot_parameter_help()
    return {"slot_parameters": parameters} if parameters is not None else None


def requires_exousia(envelope: dict | None, remainder: list[str]) -> bool:
    # The systemd launcher must remain noninteractive.
    return select_action(envelope=envelope, argv=remainder) != "run"


def main(args=None):
    return _main('slot', args)
