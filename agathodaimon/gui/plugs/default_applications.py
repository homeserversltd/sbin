"""Receipt-backed default application settings."""
from __future__ import annotations

from ._common import add_manager_row, build_settings_widget

PLUG = {"id": "default-applications", "title": "Default Applications", "icon": "preferences-desktop-apps-symbolic", "order": 90, "parent": None}

REFUSALS = {
    "program-not-installed": "That program isn't installed on this device.",
    "verify-failed": "Another setting on this device overrides this one.",
    "program-not-found": "I can't find that program.",
    "invalid:name": "Give it a name of up to 80 characters.",
    "invalid:command": "That command can't be used.",
    "launcher-not-ours": "A program with that name already exists.",
}

SPECS = [
    {"field": field, "title": title, "sheet_title": sheet, "none": none,
     "group": group, "kind": "program", "refusal_sentences": REFUSALS}
    for group, rows in (
        ("Internet", (
            ("browser", "Web browser", "Open web links with…", "No web browser is installed yet"),
            ("mail", "Mail", "Open mail links with…", "No mail program is installed yet"),
        )),
        ("Photos, music & video", (
            ("photos", "Photos", "Open photos with…", "No photo viewer is installed yet"),
            ("music", "Music", "Play music with…", "No music player is installed yet"),
            ("video", "Video", "Play videos with…", "No video player is installed yet"),
        )),
        ("Documents", (
            ("documents", "Documents", "Open documents with…", "No document editor is installed yet"),
            ("spreadsheets", "Spreadsheets", "Open spreadsheets with…", "No spreadsheet app is installed yet"),
            ("presentations", "Presentations", "Open presentations with…", "No presentation app is installed yet"),
            ("pdf_viewer", "PDFs & e-books", "Open PDFs and e-books with…", "No PDF or e-book viewer is installed yet"),
            ("text_editor", "Text editor", "Edit text files with…", "No text editor is installed yet"),
        )),
        ("Files & system", (
            ("file_manager", "File manager", "Open folders with…", "No file manager is installed yet"),
            ("archive_manager", "Archive manager", "Open archives with…", "No archive manager is installed yet"),
            ("terminal", "Terminal", "Open a terminal with…", "No terminal is installed yet"),
        )),
    )
    for field, title, sheet, none in rows
]


def build_widget():
    state = {"applications": [], "native_tool": False, "manager": None}

    def on_read(receipt):
        applications = receipt.get("applications")
        state["applications"] = applications if isinstance(applications, list) else []
        state["native_tool"] = receipt.get("native_tool") is True
        if state["manager"] is not None:
            state["manager"].set_visible(state["native_tool"])

    page = build_settings_widget(PLUG, "default-apps", "Internet", SPECS, on_read=on_read)
    manager = add_manager_row(
        page, "Another application", "Choose…", "kcm_componentchooser",
        resting_sentence="Use KDE's Default Applications to pick any installed app or type a command.",
        refusal_sentences={
            "face-app-kcm-host-absent": "KDE's Default Applications isn't installed on this device.",
            "face-app-kcm-window-not-observed": "Couldn't open the KDE Default Applications window.",
            "face-app-kcm-window-observation-unavailable": "Couldn't open the KDE Default Applications window.",
        },
    )
    state["manager"] = manager
    manager.set_visible(state["native_tool"])
    reset_group = page._settings_reset_group
    page.remove(reset_group)
    page.add(reset_group)
    return page
