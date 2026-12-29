"""Shared runtime coordinate of the Xenia register."""

from agathodaimon._nidus.path import appliance_runtime_path

REGISTER_PATH = appliance_runtime_path("xenia")

__all__ = ["REGISTER_PATH"]
