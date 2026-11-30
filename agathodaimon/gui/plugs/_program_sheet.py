"""A chooser for programs supplied by the settings receipt.

This helper only presents its inputs and returns the person's choice.  It does
not discover programs or perform a settings operation itself.
"""

import os
import shlex

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, Gtk


class _ProgramSheet:
    def __init__(self, anchor, title, field, applications, current, on_pick, on_add):
        self.anchor = anchor
        self.field = field
        self.current = current
        self.on_pick = on_pick
        self.on_add = on_add
        self.finished = False
        self.dialog = Adw.Dialog(title=title, content_width=480, content_height=560)
        self.dialog.connect("closed", self._closed)
        self.navigation = Adw.NavigationView()
        self.dialog.set_child(self.navigation)
        self.program_page = Adw.NavigationPage(title=title)
        self.navigation.add(self.program_page)

        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())
        self.program_page.set_child(toolbar)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, vexpand=True)
        for edge in ("top", "bottom", "start", "end"):
            getattr(box, "set_margin_" + edge)(12)
        toolbar.set_content(box)
        self.search = Gtk.SearchEntry(placeholder_text="Search programs", hexpand=True)
        box.append(self.search)

        # StringList holds indices only; the original receipt remains the sole
        # source for all visible text, icons and returned ids.
        self.applications = applications
        indices = Gtk.StringList.new([str(i) for i in range(len(applications))])
        self.filter = Gtk.CustomFilter.new(self._matches)
        filtered = Gtk.FilterListModel.new(indices, self.filter)
        self.selection = Gtk.SingleSelection.new(filtered)
        self.selection.set_autoselect(False)
        self.selection.set_can_unselect(True)
        self.selection.set_selected(Gtk.INVALID_LIST_POSITION)
        self.selection.set_can_unselect(False)
        factory = Gtk.SignalListItemFactory()
        factory.connect("setup", self._setup_item)
        factory.connect("bind", self._bind_item)
        self.results = Gtk.ListView.new(self.selection, factory)
        self.results.set_single_click_activate(False)
        self.results.connect("activate", self._activate)
        scroller = Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_child(self.results)
        box.append(scroller)
        actions = Adw.PreferencesGroup()
        browse = Adw.ButtonRow(title="Browse for a program file…")
        browse.connect("activated", self._browse)
        actions.add(browse)
        command = Adw.ButtonRow(title="Type a command…")
        command.connect("activated", lambda *_: self._command_page("", ""))
        actions.add(command)
        box.append(actions)
        self.search.connect("search-changed", lambda *_: self.filter.changed(Gtk.FilterChange.DIFFERENT))
        self.search.connect("activate", self._search_activate)
        keys = Gtk.EventControllerKey.new()
        keys.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        keys.connect("key-pressed", self._key_pressed)
        self.dialog.add_controller(keys)
        self.dialog.connect("map", lambda *_: self.search.grab_focus())

    def present(self):
        self.dialog.present(self.anchor)

    def _closed(self, *_):
        self.finished = True
        self.anchor.grab_focus()

    def _matches(self, item, *_):
        program = self.applications[int(item.get_string())]
        query = self.search.get_text().casefold()
        return query in (program.get("label") or "").casefold() or query in (program.get("comment") or "").casefold()

    def _setup_item(self, _factory, item):
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        for edge in ("top", "bottom", "start", "end"):
            getattr(row, "set_margin_" + edge)(8)
        image = Gtk.Image(pixel_size=32, valign=Gtk.Align.CENTER)
        row.append(image)
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        name = Gtk.Label(xalign=0, ellipsize=3)
        comment = Gtk.Label(xalign=0, ellipsize=3)
        comment.add_css_class("dim-label")
        comment.add_css_class("caption")
        text.append(name)
        text.append(comment)
        row.append(text)
        tick = Gtk.Image.new_from_icon_name("object-select-symbolic")
        row.append(tick)
        item.set_child(row)
        item._program_parts = (image, name, comment, tick)

    def _bind_item(self, _factory, item):
        program = self.applications[int(item.get_item().get_string())]
        image, name, comment, tick = item._program_parts
        icon = program.get("icon")
        if icon and os.path.isabs(icon):
            image.set_from_gicon(Gio.FileIcon.new(Gio.File.new_for_path(icon)))
        else:
            image.set_from_icon_name(icon or "application-x-executable-symbolic")
        name.set_text(program.get("label") or "")
        description = program.get("comment") or ""
        comment.set_text(description)
        comment.set_visible(bool(description))
        tick.set_visible(program.get("value") == self.current and self.current is not None)

    def _choose(self, program):
        if self.finished or not program:
            return
        self.finished = True
        try:
            self.on_pick(program["value"])
        finally:
            self.dialog.close()

    def _activate(self, _view, position):
        item = self.selection.get_model().get_item(position)
        if item is not None:
            self._choose(self.applications[int(item.get_string())])

    def _search_activate(self, *_):
        if not self.search.get_text():
            return
        self.filter.changed(Gtk.FilterChange.DIFFERENT)
        self._activate(self.results, 0)

    def _key_pressed(self, _controller, key, _code, _mods):
        if key == Gdk.KEY_Escape:
            if self.navigation.get_visible_page() != self.program_page:
                self.navigation.pop()
            elif self.search.get_text():
                self.search.set_text("")
                self.filter.changed(Gtk.FilterChange.DIFFERENT)
                self.search.grab_focus()
            else:
                self.dialog.close()
            return True
        focus = self.dialog.get_root().get_focus() if self.dialog.get_root() else None
        in_search = focus is not None and (focus == self.search or focus.is_ancestor(self.search))
        if key in (Gdk.KEY_Down, Gdk.KEY_KP_Down) and in_search:
            if self.selection.get_model().get_n_items():
                self.results.grab_focus()
                self.results.scroll_to(0, Gtk.ListScrollFlags.FOCUS | Gtk.ListScrollFlags.SELECT, None)
            return True
        return False

    def _browse(self, *_):
        chooser = Gtk.FileDialog(title="Choose a program file")
        window = self.anchor.get_root()
        chooser.open(window, None, self._file_chosen)

    def _file_chosen(self, chooser, result):
        try:
            file = chooser.open_finish(result)
            path = file.get_path() if file else None
        except Exception:
            return
        if path and not self.finished:
            self._command_page_from_path(path)

    def _command_page_from_path(self, path):
        name = os.path.splitext(os.path.basename(path))[0]
        command = '"' + path.replace('\\', '\\\\').replace('"', '\\"') + '"' if ' ' in path else path
        self._command_page(name, command)

    def _command_page(self, name, command):
        if self.navigation.get_visible_page() != self.program_page:
            return
        page = Adw.NavigationPage(title="Type a command")
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())
        page.set_child(toolbar)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for edge in ("top", "bottom", "start", "end"):
            getattr(box, "set_margin_" + edge)(12)
        toolbar.set_content(box)
        group = Adw.PreferencesGroup()
        name_row = Adw.EntryRow(title="Name", text=name)
        command_row = Adw.EntryRow(title="Command", text=command)
        terminal = Adw.SwitchRow(title="Run in a terminal", active=False)
        group.add(name_row)
        group.add(command_row)
        group.add(terminal)
        box.append(group)
        caption = Gtk.Label(label="For example: mpv --fs", xalign=0)
        caption.add_css_class("dim-label")
        caption.add_css_class("caption")
        box.append(caption)
        button = Gtk.Button(label="Use as default", halign=Gtk.Align.FILL)
        button.add_css_class("suggested-action")
        box.append(button)
        name_edited = [bool(name)]
        proposing = [False]

        def update(*_):
            value, cmd = name_row.get_text(), command_row.get_text()
            button.set_sensitive(bool(value.strip() and cmd.strip()) and len(value) <= 80 and len(cmd) <= 1024)

        def name_changed(*_):
            if not proposing[0]:
                name_edited[0] = True
            update()

        def command_changed(*_):
            if not name_edited[0]:
                try:
                    words = shlex.split(command_row.get_text())
                except ValueError:
                    words = command_row.get_text().split()
                proposed = os.path.splitext(os.path.basename(words[0]))[0][:80] if words else ""
                proposing[0] = True
                name_row.set_text(proposed)
                proposing[0] = False
            update()

        def submit(*_):
            update()
            if self.finished or not button.get_sensitive():
                return
            self.finished = True
            request = {"row": self.field, "name": name_row.get_text().strip(),
                       "command": command_row.get_text().strip(), "terminal": terminal.get_active()}
            try:
                self.on_add(request)
            finally:
                self.dialog.close()

        name_row.connect("changed", name_changed)
        command_row.connect("changed", command_changed)
        button.connect("clicked", submit)
        update()
        self.navigation.push(page)
        command_row.grab_focus()


def open_program_sheet(anchor, *, title, field, applications, current, on_pick, on_add) -> None:
    """Present a receipt-backed program chooser over anchor."""
    _ProgramSheet(anchor, title, field, applications, current, on_pick, on_add).present()
