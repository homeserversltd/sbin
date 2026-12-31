"""The GTK Settings Activity pane."""
from datetime import datetime

from . import _activity_doors as doors
from . import _activity_format as fmt
from ._attendance import GATE
from ._common_requests import _background, _receipt_ok

PLUG = {"id": "activity", "title": "Activity", "icon": "document-open-recent-symbolic", "order": 12, "parent": None}
_PAGE_SIZE = 10
_MAX_ROWS = 50


def _read_snapshot(problems_only):
    """Keep the problem count independent of what's in the visible page."""
    requests = [doors.read_problem_rows] if problems_only else [doors.read_activity_page, doors.read_problem_rows]
    receipts = []
    for read in (*requests, doors.read_recording_level):
        receipt = read()
        if not _receipt_ok(receipt):
            return receipt, None
        receipts.append(receipt)
    return receipts[0], (receipts[-2], receipts[-1])


def _rows(receipt):
    rows = receipt["rows"] if "rows" in receipt else receipt.get("events")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        return None
    return rows


def build_widget():
    import gi

    gi.require_version("Adw", "1")
    gi.require_version("Gtk", "4.0")
    from gi.repository import Adw, GLib, Gtk

    page = Adw.PreferencesPage()
    overlay = Adw.ToastOverlay(child=page)
    refresh = Gtk.Button(label="Refresh")
    overlay.header_buttons = (refresh,)

    status_group = Adw.PreferencesGroup(title="Status")
    status = Adw.ActionRow(title="Loading activity…")
    unlock = Gtk.Button(label="Unlock with PIN", valign=Gtk.Align.CENTER, visible=False)
    status.add_suffix(unlock)
    status.set_activatable_widget(unlock)
    status_group.add(status)
    page.add(status_group)

    activity_group = Adw.PreferencesGroup(title="Recent activity", visible=False)
    problem_switch = Adw.SwitchRow(title="Show only problems")
    activity_group.add(problem_switch)
    empty = Adw.ActionRow(visible=False)
    activity_group.add(empty)
    page.add(activity_group)
    day_groups = {day: Adw.PreferencesGroup(title=day, visible=False) for day in fmt.DAY_BUCKETS}
    for group in day_groups.values():
        page.add(group)

    pager_group = Adw.PreferencesGroup(visible=False)
    pager = Adw.ActionRow(title="Show 10 more")
    more = Gtk.Button(icon_name="list-add-symbolic", valign=Gtk.Align.CENTER, tooltip_text="Show 10 more")
    pager.add_suffix(more)
    pager.set_activatable_widget(more)
    pager_group.add(pager)
    page.add(pager_group)

    recording = Adw.PreferencesGroup(title="Recording", visible=False)
    detail = Adw.ExpanderRow(title="Recording detail",
                             subtitle="Higher levels record more detail and write more to the drive.")
    recording.add(detail)
    radios = {}
    for level, (label, description) in fmt.LEVELS.items():
        row = Adw.ActionRow(title=label, subtitle=description)
        radio = Gtk.CheckButton(valign=Gtk.Align.CENTER)
        if radios:
            radio.set_group(radios[1])
        radios[level] = radio
        row.add_suffix(radio)
        row.set_activatable_widget(radio)
        detail.add_row(row)
    clear_row = Adw.ActionRow(title="Clear activity log")
    clear_button = Gtk.Button(label="Clear log…", valign=Gtk.Align.CENTER)
    clear_button.add_css_class("destructive-action")
    clear_row.add_suffix(clear_button)
    clear_row.set_activatable_widget(clear_button)
    recording.add(clear_row)
    page.add(recording)

    busy = False
    loaded = False
    problems_only = False
    settled_level = None
    selected_level = None
    updating_controls = False
    next_offset = 0
    total = 0
    rendered = []
    seen_ids = set()
    viewed_at = datetime.now().astimezone()

    def toast(message):
        overlay.add_toast(Adw.Toast(title=message))

    def run(work, receive):
        nonlocal busy
        if busy:
            return
        busy = True

        def finish(result, error):
            nonlocal busy
            busy = False
            receive(result if error is None else None)
            return GLib.SOURCE_REMOVE

        _background(GLib, work, finish)

    def set_radio(level):
        nonlocal updating_controls
        updating_controls = True
        if level in radios:
            radios[level].set_active(True)
        else:
            for radio in radios.values():
                radio.set_active(False)
        updating_controls = False

    def remove_events():
        for group, row in rendered:
            group.remove(row)
        rendered.clear()
        seen_ids.clear()
        for group in day_groups.values():
            group.set_visible(False)

    def visibility(ready, locked=False):
        activity_group.set_visible(ready)
        recording.set_visible(ready)
        unlock.set_visible(locked)
        status.set_activatable(locked)
        if not ready:
            remove_events()
            pager_group.set_visible(False)

    def read_failure(locked=False):
        visibility(False, locked)
        status.set_title("Activity is locked" if locked else "Activity is unavailable")
        status.set_subtitle(
            "Enter your appliance PIN to view recent activity or change recording detail. "
            "Factory default PIN is 1 until changed in Keys."
            if locked else "Use Refresh to try reading the activity log again."
        )

    def render_rows(rows):
        new_rows = []
        for event in rows:
            event_id = event.get("id")
            if type(event_id) is int:
                if event_id in seen_ids:
                    continue
                seen_ids.add(event_id)
            at = event.get("at")
            group = day_groups[fmt.day_bucket(at, viewed_at)]
            bad = fmt.failed(event)
            pending = fmt.waiting(event)
            subtitle = " · ".join(filter(None, (
                fmt.timestamp_label(at, viewed_at), "Failed" if bad else "Waiting" if pending else "Done",
                fmt.format_duration(event.get("duration_ms")),
            )))
            row = Adw.ExpanderRow(use_markup=False)
            row.set_title(fmt.event_title(event))
            row.set_subtitle(subtitle)
            icon = "dialog-warning-symbolic" if bad else "appointment-soon-symbolic" if pending else "emblem-ok-symbolic"
            row.add_prefix(Gtk.Image.new_from_icon_name(icon))
            support = Adw.ActionRow(title="Technical details", use_markup=False)
            support.set_subtitle(fmt.technical_summary(event))
            copy = Gtk.Button(label="Copy", valign=Gtk.Align.CENTER, sensitive=bool(fmt.copy_text(event)))
            support.add_suffix(copy)
            support.set_activatable_widget(copy)

            def copy_event(button, event=event):
                button.get_clipboard().set(fmt.copy_text(event))
                toast("Activity details copied")

            copy.connect("clicked", copy_event)
            row.add_row(support)
            group.add(row)
            group.set_visible(True)
            rendered.append((group, row))
            new_rows.append(row)
        return new_rows

    def update_pager(new_rows=(), pager_focus=None):
        can_load = not problems_only and 0 < next_offset < min(total, _MAX_ROWS)
        capped = not problems_only and len(rendered) >= _MAX_ROWS
        pager.set_title("Showing the latest 50 events." if capped else "Show 10 more")
        more.set_visible(can_load)
        pager.set_activatable(can_load)
        pager_group.set_visible(can_load or capped)
        if pager_focus is not None:
            # Keep the same control; if it goes away, focus activity, not Clear.
            targets = (pager_focus,) if can_load else (*new_rows, problem_switch)
            for target in targets:
                if target.grab_focus():
                    break

    def reload():
        mode = problems_only

        def receive(result):
            nonlocal settled_level, selected_level, next_offset, total, viewed_at
            if result is None or result[1] is None:
                read_failure(result is not None and doors.is_admin_locked(result[0]))
                return
            receipt, (problems, level_receipt) = result
            rows, recent_problems = _rows(receipt), _rows(problems)
            level = level_receipt.get("level")
            count = len(rows) if mode and rows is not None else receipt.get("total_lines")
            if (rows is None or recent_problems is None or type(level) is not int or level not in radios
                    or type(count) is not int or count < len(rows)):
                read_failure()
                return
            settled_level = selected_level = level
            set_radio(level)
            visibility(True)
            number = len(recent_problems)
            status.set_title("All quiet: no problems recently" if number == 0 else
                             "1 recent problem" if number == 1 else
                             "50 or more recent problems" if number >= _MAX_ROWS else f"{number} recent problems")
            status.set_subtitle(f"Recording detail: {fmt.LEVELS[level][0]}")
            remove_events()
            viewed_at = datetime.now().astimezone()
            page_rows = rows[:_MAX_ROWS if mode else _PAGE_SIZE]
            total, next_offset = count, len(page_rows)
            empty.set_title("No problems recorded recently." if mode else "No activity recorded yet.")
            empty.set_subtitle("" if mode else "Settings changes, automatic updates, sign-ins, and problems will appear here.")
            empty.set_visible(not rows)
            render_rows(page_rows)
            update_pager()

        run(lambda: _read_snapshot(mode), receive)

    def first_map(_widget):
        nonlocal loaded
        if not loaded:
            loaded = True
            reload()

    def switch_mode(switch, _property):
        nonlocal problems_only, updating_controls
        if updating_controls:
            return
        if busy:
            updating_controls = True
            switch.set_active(problems_only)
            updating_controls = False
            return
        problems_only = switch.get_active()
        reload()

    def show_more(_button):
        if busy or problems_only or not 0 < next_offset < min(total, _MAX_ROWS):
            return
        offset = next_offset
        limit = min(_PAGE_SIZE, _MAX_ROWS - offset)

        def receive(receipt):
            nonlocal next_offset, total
            if receipt is not None and doors.is_admin_locked(receipt):
                read_failure(True)
                return
            rows = _rows(receipt) if receipt is not None and _receipt_ok(receipt) else None
            count = receipt.get("total_lines") if rows is not None else None
            if rows is None or type(count) is not int or count < 0:
                toast("Could not load more activity")
                return
            root = overlay.get_root()
            focus = root.get_focus() if isinstance(root, Gtk.Window) else None
            next_offset = offset + len(rows[:limit]) if rows else count
            total = count
            update_pager(render_rows(rows[:limit]), focus if focus in (more, pager) else None)

        run(lambda: doors.read_activity_page(offset, limit), receive)

    def unlock_clicked(button):
        stale = GATE.attendance

        def receive(opened):
            if opened:
                reload()
            else:
                toast("Activity is still locked")

        run(lambda: GATE.reopen_inline(button, body="Enter your appliance PIN to unlock Activity.",
                                       stale_attendance=stale), receive)

    def mutate(action, success_message, failure_message):
        def work():
            stale = GATE.attendance
            receipt = action()
            if doors.is_admin_locked(receipt) and GATE.reopen_inline(overlay, stale_attendance=stale):
                return action()
            return receipt

        def receive(receipt):
            ok = receipt is not None and _receipt_ok(receipt)
            if not ok:
                set_radio(settled_level)
            toast(success_message if ok else failure_message)
            # The same read path owns both the retained clear deed and the true empty state.
            reload()

        run(work, receive)

    def choose_level(radio, level):
        nonlocal selected_level
        if updating_controls or not radio.get_active():
            return
        if busy:
            set_radio(selected_level)
            return
        if level == settled_level:
            return
        selected_level = level
        mutate(lambda: doors.set_recording_level(level), "Recording detail saved", "Could not save recording detail")

    def confirm_clear(_button):
        if busy or not overlay.get_mapped():
            return
        dialog = Adw.AlertDialog(heading="Clear activity log?",
                                 body="Saved events will be removed. A record of the clear itself may remain.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("clear", "Clear log")
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.set_response_appearance("clear", Adw.ResponseAppearance.DESTRUCTIVE)
        unmap = overlay.connect("unmap", lambda _overlay: dialog.force_close())

        def respond(_dialog, response):
            if overlay.handler_is_connected(unmap):
                overlay.disconnect(unmap)
            if response == "clear" and overlay.get_mapped():
                mutate(doors.clear_activity_log, "Activity log cleared", "Could not clear the activity log")

        dialog.connect("response", respond)
        dialog.present(overlay)

    refresh.connect("clicked", lambda _button: reload())
    problem_switch.connect("notify::active", switch_mode)
    more.connect("clicked", show_more)
    unlock.connect("clicked", unlock_clicked)
    clear_button.connect("clicked", confirm_clear)
    for level, radio in radios.items():
        radio.connect("toggled", choose_level, level)
    overlay.connect("map", first_map)
    return overlay
