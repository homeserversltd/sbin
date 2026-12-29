# -*- coding: utf-8 -*-
"""
Central configuration for linker TUI.
Contains static paths, keybinds, and other constants.
"""

# Default start directories (in order of preference)
DEFAULT_TORRENTS_DIR = "/mnt/nas/torrents/complete"
DEFAULT_DOWNLOADS_DIR = "/mnt/nas/downloads/complete"
DEFAULT_START_DIRS = [DEFAULT_TORRENTS_DIR, DEFAULT_DOWNLOADS_DIR]

# Keybinds for the TUI
TUI_KEYBINDS = [
    ("h", "go_up", "Parent"),
    ("j", "move_down", "Down"),
    ("k", "move_up", "Up"),
    ("l", "enter_dir", "Open"),
    ("space", "toggle_select", "Select"),
    ("d", "deploy", "Deploy"),
    ("enter", "deploy", "Deploy"),
    ("p", "deploy", "Deploy"),
    ("delete", "delete_link", "Delete"),
    ("r", "rename", "Rename"),
    ("n", "new_dir", "Mkdir"),
    ("q", "quit", "Quit"),
]

