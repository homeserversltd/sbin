"""Page, card and dialog construction for the Updates plug."""
from __future__ import annotations

from typing import Any
from .notifications import _profile
from ._harmonia_updates_format import _WEEKDAYS


class UpdatesView:
    def build_stack(self):
        self.stack = self.Gtk.Stack(hexpand=True, vexpand=True)
        updates_page = self.Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        updates_page.set_policy(self.Gtk.PolicyType.NEVER, self.Gtk.PolicyType.AUTOMATIC)
        clamp = self.Adw.Clamp(maximum_size=900, tightening_threshold=600)
        updates_page.set_child(clamp)
        column = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=24)
        for edge in ("top", "bottom", "start", "end"):
            getattr(column, f"set_margin_{edge}")(18)
        clamp.set_child(column)
        self.max_page = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=8, hexpand=True, vexpand=True)
        for edge in ("top", "bottom", "start", "end"):
            getattr(self.max_page, f"set_margin_{edge}")(12)
        self.stack.add_named(updates_page, "updates")
        self.stack.add_named(self.max_page, "diff")
        self.stack.set_visible_child_name("updates")
        return column

    def build_dialogs(self):
        self.modules_dialog, self.modules_dialog_body = self.make_dialog("Update modules", 760)
        self.history_dialog, self.history_dialog_body = self.make_dialog("Update history", 640, scroll=False)
        self.schedule_dialog, self.schedule_body = self.make_dialog("Update schedule", 480, scroll=False)
        self.silenced_dialog, self.silenced_box = self.make_dialog("Silenced updates", 760)
        self.silenced_box.set_spacing(10)

    def build_status_card(self, column):
        status_group = self.Adw.PreferencesGroup()
        column.append(status_group)
        status_card = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=12)
        status_card.add_css_class("card")
        status_group.add(status_card)
        status_top = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=18)
        for edge in ("top", "start", "end"):
            getattr(status_top, f"set_margin_{edge}")(18)
        status_card.append(status_top)
        self.status_icon = self.Gtk.Image()
        self.status_icon.set_pixel_size(64)
        self.status_icon.set_valign(self.Gtk.Align.START)
        self.status_icon.add_css_class("dim-label")
        status_top.append(self.status_icon)
        status_text = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=6, hexpand=True)
        status_top.append(status_text)
        self.headline_label = self.Gtk.Label(label="Update status unavailable", xalign=0, single_line_mode=True, ellipsize=self.Pango.EllipsizeMode.END)
        self.headline_label.add_css_class("title-1")
        status_text.append(self.headline_label)
        self.last_update_label = self.Gtk.Label(label="Last update time unavailable", xalign=0, wrap=True)
        self.last_update_label.add_css_class("dim-label")
        status_text.append(self.last_update_label)
        hero_details = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=8)
        for edge in ("bottom", "start", "end"):
            getattr(hero_details, f"set_margin_{edge}")(18)
        status_card.append(hero_details)
        self.outcomes_caption = self.Gtk.Label(label="Last 10 runs", xalign=0)
        self.outcomes_caption.add_css_class("dim-label")
        hero_details.append(self.outcomes_caption)
        self.outcomes_box = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=2)
        hero_details.append(self.outcomes_box)
        self.outcomes_message = self.Gtk.Label(xalign=0, wrap=True)
        self.outcomes_box.append(self.outcomes_message)
        self.outcome_buttons = []
        for _ in range(10):
            button = self.Gtk.Button(child=self.Gtk.Image(), visible=False)
            button.add_css_class("flat")
            self.outcomes_box.append(button)
            self.outcome_buttons.append(button)
        self.failure_signals_box = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=4)
        hero_details.append(self.failure_signals_box)
        self.status_error_label = self.Gtk.Label(xalign=0, wrap=True)
        self.status_error_label.add_css_class("error")
        hero_details.append(self.status_error_label)
        self.update_message_row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        self.update_message_row.set_visible(False)
        hero_details.append(self.update_message_row)
        self.update_message_label = self.Gtk.Label(xalign=0, wrap=True)
        self.update_message_row.append(self.update_message_label)
        self.update_clock_label = self.Gtk.Label(xalign=0, valign=self.Gtk.Align.START)
        self.update_clock_label.add_css_class("monospace")
        self.update_clock_label.update_state([self.Gtk.AccessibleState.HIDDEN], [True])
        self.update_message_row.append(self.update_clock_label)
        self.device = {"hometv": "TV", "homesi": "HomeSI", "homeconsole": "HomeConsole"}.get(_profile(), "device")
        self.update_keep_on_label = self.Gtk.Label(label=f"Leave this {self.device} powered on.", xalign=0, wrap=True)
        self.update_keep_on_label.add_css_class("dim-label")
        self.update_keep_on_label.set_visible(False)
        hero_details.append(self.update_keep_on_label)
        update_actions = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8, valign=self.Gtk.Align.CENTER)
        hero_details.append(update_actions)
        self.check_button = self.Gtk.Button(label="Check for updates")
        self.software_pending: bool | None = None
        self.software_update_count = 0
        self.update_button = self.Gtk.Button(label="Update Now")
        self.update_button.add_css_class("suggested-action")
        self.update_button.add_css_class("pill")
        update_actions.append(self.update_button)
        update_actions.append(self.check_button)
        self.update_spinner = self.Gtk.Spinner()
        self.update_spinner.update_state([self.Gtk.AccessibleState.HIDDEN], [True])

    def build_settings_rows(self, column):
        settings_group = self.Adw.PreferencesGroup()
        column.append(settings_group)
        self.timer_row = self.Adw.ActionRow(title="Automatic updates", subtitle="Checking…")
        settings_group.add(self.timer_row)
        self.timer_switch = self.Gtk.Switch(valign=self.Gtk.Align.CENTER)
        self.timer_switch.set_sensitive(False)
        self.timer_switch.set_visible(False)
        self.timer_switch.update_property([self.Gtk.AccessibleProperty.LABEL], ["Automatic updates"])
        self.timer_row.add_suffix(self.timer_switch)
        self.schedule_row = self.Adw.ActionRow(title="Schedule", subtitle="Checking…", activatable=True)
        self.schedule_row.add_suffix(self.Gtk.Image.new_from_icon_name("go-next-symbolic"))
        settings_group.add(self.schedule_row)
        self.safe_mode_row = self.Adw.ActionRow(title="Safe mode", subtitle="Checking…")
        settings_group.add(self.safe_mode_row)
        self.safe_info = self.Gtk.Button(icon_name="dialog-information-symbolic", valign=self.Gtk.Align.CENTER)
        self.safe_info.add_css_class("flat")
        self.safe_info.set_tooltip_text("Compare Safe mode and Developer mode")
        self.safe_info.update_property([self.Gtk.AccessibleProperty.LABEL], ["Compare Safe mode and Developer mode"])
        self.safe_mode_row.add_suffix(self.safe_info)
        self.safe_mode_switch = self.Gtk.Switch(valign=self.Gtk.Align.CENTER)
        self.safe_mode_switch.set_sensitive(False)
        self.safe_mode_switch.set_visible(False)
        self.safe_mode_switch.update_property([self.Gtk.AccessibleProperty.LABEL], ["Safe mode"])
        self.safe_mode_row.add_suffix(self.safe_mode_switch)

        self.pending_group = self.Adw.PreferencesGroup(description="An update changed these files, but your copy is different. Use New Version takes the update; Keep Mine keeps yours and stops asking.")
        column.append(self.pending_group)
        self.pending_box = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=10)
        self.pending_group.add(self.pending_box)
        self.more_group = self.Adw.PreferencesGroup(title="More")
        column.append(self.more_group)
        self.modules_button = self.more_row("Modules")
        self.history_button = self.more_row("History")
        self.silenced_button = self.more_row("Silenced files")

    def build_module_dialog(self):
        module_box = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=10)
        self.breaker = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL)
        self.breaker.add_css_class("card")
        self.breaker.add_css_class("harmonia-updates-breaker")
        self.breaker_style = self.Gtk.CssProvider()
        breaker_css = (
            ".harmonia-updates-breaker.accent {"
            " background-color: mix(@card_bg_color, @accent_bg_color, 0.18);"
            " color: @card_fg_color;"
            " box-shadow: inset 0 0 0 2px alpha(@accent_color, 0.55); }"
            " .update-module-repo-pill {"
            " background-color: alpha(@card_fg_color, 0.08);"
            " border-radius: 999px; padding: 2px 6px; }"
        )
        if hasattr(self.breaker_style, "load_from_string"):
            self.breaker_style.load_from_string(breaker_css)
        else:
            self.breaker_style.load_from_data(breaker_css.encode("utf-8"))
        breaker_body = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=8)
        for edge in ("top", "bottom", "start", "end"):
            getattr(breaker_body, f"set_margin_{edge}")(12)
        self.breaker.set_hexpand(True)
        self.breaker.append(breaker_body)
        module_box.append(self.breaker)

        breaker_bar = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        breaker_title = self.Gtk.Label(label="Safe mode", xalign=0)
        breaker_title.add_css_class("title-4")
        breaker_bar.append(breaker_title)
        modules_safe_info = self.Gtk.Button(icon_name="dialog-information-symbolic", valign=self.Gtk.Align.CENTER)
        modules_safe_info.add_css_class("flat")
        compare_label = "Compare Safe mode and Developer mode"
        modules_safe_info.set_tooltip_text(compare_label)
        modules_safe_info.update_property([self.Gtk.AccessibleProperty.LABEL], [compare_label])
        breaker_bar.append(modules_safe_info)
        self.modules_safe_switch = self.Gtk.Switch(
            halign=self.Gtk.Align.END, valign=self.Gtk.Align.CENTER, hexpand=True, sensitive=False,
        )
        self.modules_safe_switch.update_property([self.Gtk.AccessibleProperty.LABEL], ["Safe mode"])
        breaker_bar.append(self.modules_safe_switch)
        breaker_body.append(breaker_bar)

        self.modules_safe_summary = self.Gtk.Label(xalign=0, single_line_mode=True, ellipsize=self.Pango.EllipsizeMode.END)
        breaker_body.append(self.modules_safe_summary)
        self.modules_safe_feedback = self.Gtk.Label(xalign=0, wrap=True, visible=False)
        breaker_body.append(self.modules_safe_feedback)
        self.core_module_flow = self.make_module_flow()
        breaker_body.append(self.core_module_flow)

        self.other_modules = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=8)
        other_modules_title = self.Gtk.Label(label="Other modules", xalign=0)
        other_modules_title.add_css_class("heading")
        self.other_modules.append(other_modules_title)
        self.other_module_flow = self.make_module_flow()
        self.other_modules.append(self.other_module_flow)
        module_box.append(self.other_modules)

        self.comparison_dialog = self.Adw.AlertDialog(heading="Safe mode vs Developer mode")
        self.comparison_dialog.add_response("close", "Close")
        self.comparison_dialog.set_default_response("close")
        self.comparison_dialog.set_close_response("close")
        comparison_columns = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, homogeneous=True, spacing=20)
        for title, explanation in (
            ("Safe mode", "Core updates follow a verified, tested set of releases.\n\n"
                          "Failed updates roll back automatically.\n\n"
                          "External packages wait 7 days after release."),
            ("Developer mode", "Modules take their newest release right away.\n\n"
                               "There’s no automatic rollback on a failed step.\n\n"
                               "External packages update immediately."),
        ):
            column = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=8)
            heading = self.Gtk.Label(label=title, xalign=0)
            heading.add_css_class("heading")
            column.append(heading)
            column.append(self.Gtk.Label(label=explanation, xalign=0, wrap=True, width_chars=18, max_width_chars=26))
            comparison_columns.append(column)
        self.comparison_dialog.set_extra_child(comparison_columns)
        modules_safe_info.connect("clicked", lambda button: self.comparison_dialog.present(button))
        self.safe_info.connect("clicked", lambda button: self.comparison_dialog.present(button))

        self.module_empty_label = self.Gtk.Label(label="No update modules were reported.", xalign=0, wrap=True)
        self.module_empty_label.add_css_class("dim-label")
        self.module_empty_label.set_visible(False)
        module_box.append(self.module_empty_label)
        self.module_error_label = self.Gtk.Label(xalign=0, wrap=True)
        self.module_error_label.add_css_class("error")
        module_box.append(self.module_error_label)
        self.modules_dialog_body.append(module_box)
        self.module_layout: list[tuple[str, str, str, str, bool]] | None = None
        self.module_controls: dict[str, tuple[Any, int, Any, Any]] = {}

    def build_history_dialog(self):
        self.history_views = self.Adw.ViewStack(vexpand=True)
        history_switcher = self.Adw.ViewSwitcher(stack=self.history_views, halign=self.Gtk.Align.CENTER)
        self.history_dialog_body.append(history_switcher)
        self.history_dialog_body.append(self.history_views)
        recent_page = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=12)
        self.history_views.add_titled(recent_page, "recent", "Recent runs")
        ledger_page = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=12)
        self.history_views.add_titled(ledger_page, "ledger", "Ledger")
        self.ledger_box = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=10)
        ledger_page.append(self.scroll_view(self.ledger_box))
        ledger_footer = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        ledger_page.append(ledger_footer)
        self.ledger_previous = self.Gtk.Button(label="Previous")
        self.ledger_next = self.Gtk.Button(label="Next")
        self.ledger_refresh = self.Gtk.Button(label="Refresh")
        self.ledger_page_label = self.Gtk.Label(label="Page 1 of 1 (0 entries)", hexpand=True)
        for widget in (self.ledger_previous, self.ledger_page_label, self.ledger_next, self.ledger_refresh):
            ledger_footer.append(widget)
        self.history_filter = self.Gtk.DropDown.new_from_strings(["All modules"])
        self.history_filter.set_halign(self.Gtk.Align.START)
        self.history_filter.update_property([self.Gtk.AccessibleProperty.LABEL], ["Filter by module"])
        recent_page.append(self.history_filter)
        self.history_box = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=10)
        recent_page.append(self.scroll_view(self.history_box))
        self.history_module_ids: list[str] = []

    def build_schedule_dialog(self):
        self.preset_picker = self.Gtk.DropDown.new_from_strings(["Every hour", "Every day", "Once a week", "Once a month"])
        self.preset_picker.update_property([self.Gtk.AccessibleProperty.LABEL], ["Frequency"])
        self.schedule_body.append(self.preset_picker)
        self.weekday_row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        self.weekday_row.append(self.Gtk.Label(label="Weekday", hexpand=True, xalign=0))
        self.weekday_picker = self.Gtk.DropDown.new_from_strings(list(_WEEKDAYS))
        self.weekday_picker.update_property([self.Gtk.AccessibleProperty.LABEL], ["Weekday"])
        self.weekday_row.append(self.weekday_picker)
        self.schedule_body.append(self.weekday_row)
        self.day_row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        self.day_row.append(self.Gtk.Label(label="Day of month", hexpand=True, xalign=0))
        self.day_picker = self.Gtk.SpinButton.new_with_range(1, 28, 1)
        self.day_picker.update_property([self.Gtk.AccessibleProperty.LABEL], ["Day of month"])
        self.day_row.append(self.day_picker)
        self.schedule_body.append(self.day_row)
        self.time_row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        self.time_row.append(self.Gtk.Label(label="Time", hexpand=True, xalign=0))
        self.hour_picker = self.Gtk.SpinButton.new_with_range(0, 23, 1)
        self.minute_picker = self.Gtk.SpinButton.new_with_range(0, 59, 1)
        self.hour_picker.update_property([self.Gtk.AccessibleProperty.LABEL], ["Hour"])
        self.minute_picker.update_property([self.Gtk.AccessibleProperty.LABEL], ["Minute"])
        self.time_row.append(self.hour_picker)
        self.time_row.append(self.Gtk.Label(label=":"))
        self.time_row.append(self.minute_picker)
        self.schedule_body.append(self.time_row)
        self.schedule_summary = self.Gtk.Label(xalign=0, wrap=True)
        self.schedule_body.append(self.schedule_summary)
        self.schedule_feedback = self.Gtk.Label(xalign=0, wrap=True)
        self.schedule_body.append(self.schedule_feedback)
        schedule_actions = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8, halign=self.Gtk.Align.END)
        self.schedule_cancel = self.Gtk.Button(label="Cancel")
        self.schedule_save = self.Gtk.Button(label="Save schedule")
        self.schedule_save.add_css_class("suggested-action")
        schedule_actions.append(self.schedule_cancel)
        schedule_actions.append(self.schedule_save)
        self.schedule_body.append(schedule_actions)

    def scroll_view(self, body: Any) -> Any:
        scroller = self.Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        scroller.set_policy(self.Gtk.PolicyType.NEVER, self.Gtk.PolicyType.AUTOMATIC)
        scroller.set_child(body)
        return scroller

    def make_dialog(self, title: str, width: int, *, scroll: bool=True) -> tuple[Any, Any]:
        dialog = self.Adw.Dialog(title=title, content_width=width, content_height=560)
        body = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=12)
        for edge in ("top", "bottom", "start", "end"):
            getattr(body, f"set_margin_{edge}")(18)
        view = self.Adw.ToolbarView()
        view.add_top_bar(self.Adw.HeaderBar())
        view.set_content(self.scroll_view(body) if scroll else body)
        dialog.set_child(view)
        return dialog, body

    def more_row(self, title: str) -> Any:
        row = self.Adw.ActionRow(title=title, activatable=True)
        row.add_suffix(self.Gtk.Image.new_from_icon_name("go-next-symbolic"))
        self.more_group.add(row)
        return row

    def make_module_flow(self) -> Any:
        return self.Gtk.FlowBox(
            selection_mode=self.Gtk.SelectionMode.NONE, homogeneous=True,
            min_children_per_line=1, max_children_per_line=2,
            column_spacing=10, row_spacing=10, valign=self.Gtk.Align.START,
        )

    def clear(self, box: Any) -> None:
        child = box.get_first_child()
        while child is not None:
            following = child.get_next_sibling()
            box.remove(child)
            child = following

    def append_message(self, box: Any, message: str, *, error: bool=False) -> Any:
        label = self.Gtk.Label(label=message, xalign=0, wrap=True)
        label.add_css_class("error" if error else "dim-label")
        box.append(label)
        return label

    def make_card(self) -> tuple[Any, Any]:
        """Return a card and its padded body."""
        card = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL)
        card.add_css_class("card")
        body = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=8)
        for edge in ("top", "bottom", "start", "end"):
            getattr(body, f"set_margin_{edge}")(16)
        card.append(body)
        return card, body
