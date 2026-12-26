"""Harmonia module-toggle refusals at the JSON splice boundary."""
from agathodaimon._nidus import json_splice


class ToggleError(ValueError):
    """A refusal in the module-toggle wire vocabulary."""


def load(raw: str):
    try:
        return json_splice.load(raw)
    except json_splice.JsonSpliceError as error:
        reason = str(error).removeprefix("json-splice-")
        raise ToggleError(f"agathodaimon-harmonia-module-toggle-config-{reason}") from error


def object_members(raw: str, start: int = 0):
    try:
        return json_splice.object_members(raw, start)
    except json_splice.JsonSpliceError as error:
        reason = str(error).removeprefix("json-splice-")
        raise ToggleError(f"agathodaimon-harmonia-module-toggle-config-{reason}") from error
