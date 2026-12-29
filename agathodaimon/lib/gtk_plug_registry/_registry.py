"""Read the settings shell’s Python plug assets, without starting GTK."""
from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Callable


PLUG_KEYS = ("id", "title", "icon", "order", "parent")
PLUGS_DIR = Path(__file__).resolve().parents[2] / "gui" / "plugs"


@dataclass(frozen=True)
class Plug:
    ident: str
    title: str
    icon: str
    order: int
    parent: str | None
    build_widget: Callable[[], Any]
    module: ModuleType


def load_plug_asset(path: Path) -> ModuleType:
    name = f"agathodaimon.gui.plugs.{path.stem}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _validate(module: ModuleType, path: Path) -> Plug:
    contract = getattr(module, "PLUG", None)
    if not isinstance(contract, dict) or set(contract) != set(PLUG_KEYS):
        raise ValueError(f"{path.name}: PLUG must contain exactly {', '.join(PLUG_KEYS)}")
    ident = contract["id"]
    title = contract["title"]
    icon = contract["icon"]
    order = contract["order"]
    parent = contract["parent"]
    if not isinstance(ident, str) or not ident or not ident.replace("-", "").replace("_", "").isalnum():
        raise ValueError(f"{path.name}: invalid id")
    if not isinstance(title, str) or not title:
        raise ValueError(f"{path.name}: invalid title")
    if not isinstance(icon, str) or not icon:
        raise ValueError(f"{path.name}: invalid icon")
    if not isinstance(order, int) or isinstance(order, bool):
        raise ValueError(f"{path.name}: invalid order")
    if parent is not None and (not isinstance(parent, str) or not parent):
        raise ValueError(f"{path.name}: invalid parent")
    builder = getattr(module, "build_widget", None)
    if not callable(builder):
        raise ValueError(f"{path.name}: build_widget is not callable")
    return Plug(ident, title, icon, order, parent, builder, module)


def discover_plugs(directory: Path = PLUGS_DIR) -> dict[str, Plug]:
    registry: dict[str, Plug] = {}
    for path in sorted(directory.glob("*.py")):
        if path.name.startswith("_") or path.name == "index.py":
            continue
        module = load_plug_asset(path)
        if hasattr(module, "PLUG") and module.PLUG is None:
            continue
        plug = _validate(module, path)
        if plug.ident in registry:
            raise ValueError(f"duplicate plug id: {plug.ident}")
        registry[plug.ident] = plug
    for plug in registry.values():
        if plug.parent is not None and plug.parent not in registry:
            raise ValueError(f"{plug.ident}: missing parent {plug.parent}")
        seen = {plug.ident}
        parent = plug.parent
        while parent is not None:
            if parent in seen:
                raise ValueError(f"{plug.ident}: parent cycle")
            seen.add(parent)
            parent = registry[parent].parent
    return registry


def ordered_plugs(registry: dict[str, Plug]) -> list[tuple[Plug, int]]:
    children: dict[str | None, list[Plug]] = {}
    for plug in registry.values():
        children.setdefault(plug.parent, []).append(plug)
    for values in children.values():
        values.sort(key=lambda item: (item.order, item.title.casefold(), item.ident))
    result: list[tuple[Plug, int]] = []

    def append(parent: str | None, depth: int) -> None:
        for plug in children.get(parent, []):
            result.append((plug, depth))
            append(plug.ident, depth + 1)

    append(None, 0)
    return result
