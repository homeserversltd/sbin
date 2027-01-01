"""Normalize optional receipt signals."""


def nullable_signal(value):
    """Use null for the three representations of an unblocked refusal slot."""
    return None if value in (None, "", "none") else value
