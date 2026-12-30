"""Schedule appliance power-off."""
from agathodaimon.appliance.power._schedule import main as schedule_power


def main(argv=None):
    return schedule_power("poweroff")
