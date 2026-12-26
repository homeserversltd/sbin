"""Bind a legacy stop to a canonical main without touching its input or output."""

from importlib import import_module


def forward(module: str, /, **kwargs):
    """Bind trusted stop-local keywords, including the invoked band."""
    def main(argv=None):
        return import_module(module).main(argv, **kwargs)

    return main
