"""Tray icon: green normally, red after an incident until the user looks."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Protocol

if TYPE_CHECKING:
    from PIL.Image import Image

log = logging.getLogger(__name__)

GREEN, RED, DARK = "#D4F25E", "#FF7A52", "#0F1214"


@dataclass(frozen=True)
class TrayActions:
    open: Callable[[], None]
    toggle_pause: Callable[[], None]
    is_paused: Callable[[], bool]
    quit: Callable[[], None]


class Tray(Protocol):
    def start(self) -> None: ...
    def set_alert(self, alert: bool) -> None: ...
    def refresh(self) -> None:
        """Mode changed: update the Pause / Resume entry."""
    def stop(self) -> None: ...


def icon(alert: bool, size: int = 64) -> "Image":
    """App icon (64 x 64 grid): the 2-of-3 rule. Two linked signals and a hollow
    one normally, all three linked after an incident."""
    from PIL import Image, ImageDraw

    k = 4 * size / 64  # drawn at 4x, then reduced for smooth edges
    image = Image.new("RGBA", (4 * size, 4 * size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def dot(x, y, r, fill):
        draw.ellipse([(x - r) * k, (y - r) * k, (x + r) * k, (y + r) * k], fill=fill)

    def link(x1, y1, x2, y2):
        draw.line([(x1 * k, y1 * k), (x2 * k, y2 * k)], fill=DARK, width=round(7 * k))

    tile = RED if alert else GREEN
    draw.rounded_rectangle([0, 0, 4 * size - 1, 4 * size - 1], radius=14 * k, fill=tile)
    link(32, 17.5, 17, 45)
    if alert:
        link(32, 17.5, 47, 45)
        link(17, 45, 47, 45)
    for x, y in ((32, 17.5), (17, 45), (47, 45)):
        dot(x, y, 9.5, DARK)
    if not alert:
        dot(47, 45, 4.5, tile)  # hollow: this signal has not fired
    return image.resize((size, size), Image.Resampling.LANCZOS)


class PystrayTray:
    def __init__(self, actions: TrayActions) -> None:
        import pystray

        item = pystray.MenuItem
        self._icons = {alert: icon(alert) for alert in (False, True)}
        self._icon: Any = pystray.Icon("sentinel", self._icons[False], "Sentinel", pystray.Menu(
            item("Open Sentinel", lambda: actions.open(), default=True),
            item(lambda _: "Resume protection" if actions.is_paused() else "Pause protection",
                 lambda: actions.toggle_pause()),
            pystray.Menu.SEPARATOR,
            item("Quit", lambda: actions.quit()),
        ))

    def start(self) -> None:
        self._icon.run_detached()

    def set_alert(self, alert: bool) -> None:
        self._icon.icon = self._icons[alert]
        self._icon.title = "Sentinel — incident detected" if alert else "Sentinel"

    def refresh(self) -> None:
        self._icon.update_menu()

    def stop(self) -> None:
        self._icon.stop()


def create(actions: TrayActions) -> Tray | None:
    """``None`` if this desktop has no usable tray; the window then can't hide."""
    try:
        return PystrayTray(actions)
    except Exception as exc:  # pystray picks a backend on import and raises whatever that raises
        log.warning("no tray icon: %s", exc)
        return None
