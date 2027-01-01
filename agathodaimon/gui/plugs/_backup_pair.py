"""The shared, worker-to-GTK backup drive chooser."""
from __future__ import annotations

import threading
from typing import Any, Callable


def choose_drive(parent: Any, candidates: list[dict[str, Any]], size: Callable[[Any], str]) -> str | None:
    from gi.repository import Adw, GLib, Gtk

    done = threading.Event()
    answer: list[str | None] = [None]

    def show() -> bool:
        try:
            if not parent.get_mapped():
                done.set()
                return False
            dialog = Adw.AlertDialog(heading="Choose a backup drive", body="Choose the USB drive to use for backups.")
            choices = Gtk.StringList.new([
                f"{row.get('model') or 'USB drive'} · {size(row.get('sizeBytes'))} · {row['device']}"
                for row in candidates
            ])
            dropdown = Gtk.DropDown(model=choices)
            dialog.set_extra_child(dropdown)
            dialog.add_response("cancel", "Cancel")
            dialog.add_response("choose", "Choose")
            dialog.set_default_response("choose")
            dialog.set_close_response("cancel")
            def responded(_dialog: Any, response: str) -> None:
                if done.is_set():
                    return
                try:
                    selected = dropdown.get_selected()
                    if response == "choose" and selected < len(candidates):
                        answer[0] = candidates[selected]["device"]
                    parent.disconnect(unmap)
                finally:
                    done.set()

            def unmapped(_widget: Any) -> None:
                responded(dialog, "cancel")
                dialog.close()

            unmap = parent.connect("unmap", unmapped)
            dialog.connect("response", responded)
            dialog.present(parent)
        except Exception:
            done.set()
        return False

    GLib.idle_add(show)
    done.wait()
    return answer.pop()
