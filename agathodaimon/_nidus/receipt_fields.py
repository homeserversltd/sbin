"""Canonical-first reads across the Wave 2B receipt cutover."""

_LEGACY_FIELDS = {
    "first_missing_signal": "firstMissingSignal",
    "mutation_performed": "mutationPerformed",
    "door_signal": "doorSignal",
    "failed_stage": "failedStage",
    "first_missing_field": "firstMissingField",
}


def receipt_field_spellings(name):
    """Return the spellings to consume before forwarding receipt metadata."""
    return name, _LEGACY_FIELDS[name]


def receipt_member(receipt, name, default=None):
    """Select a spelling by presence, before interpreting null or other values."""
    if name in receipt:
        return receipt[name]
    return receipt.get(_LEGACY_FIELDS[name], default)


def nullable_signal(value):
    """Use null for the three representations of an unblocked refusal slot."""
    return None if value in (None, "", "none") else value


def receipt_signal(receipt, name="first_missing_signal", default=None):
    return nullable_signal(receipt_member(receipt, name, default))
