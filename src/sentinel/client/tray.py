"""Tray icon: green shield normally, red after an incident until the user looks."""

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


def shield(alert: bool, size: int = 64) -> "Image":
    """The shield from the mock-ups (24 x 24 path), filled so it reads at 16 px."""
    from PIL import Image, ImageDraw

    scale = 4 * size / 24  # drawn at 4x, then reduced for smooth edges
    image = Image.new("RGBA", (4 * size, 4 * size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def curve(p0, p1, p2, p3):
        for i in range(17):
            t = i / 16
            yield tuple(((1 - t) ** 3 * a + 3 * (1 - t) ** 2 * t * b + 3 * (1 - t) * t * t * c + t**3 * d) * scale
                        for a, b, c, d in zip(p0, p1, p2, p3))

    def line(*points):
        draw.line([(x * scale, y * scale) for x, y in points], fill=DARK, width=round(2.6 * scale), joint="curve")

    outline = [(12 * scale, 1.5 * scale), (3 * scale, 4.9 * scale), (3 * scale, 11.5 * scale)]
    outline += curve((3, 11.5), (3, 17.1), (6.8, 21.1), (12, 22.7))
    outline += curve((12, 22.7), (17.2, 21.1), (21, 17.1), (21, 11.5))
    outline += [(21 * scale, 4.9 * scale)]
    draw.polygon(outline, fill=RED if alert else GREEN)
    if alert:
        line((12, 7), (12, 13))
        draw.ellipse([10.6 * scale, 15 * scale, 13.4 * scale, 17.8 * scale], fill=DARK)
    else:
        line((8, 12), (11, 15), (16, 9.5))
    return image.resize((size, size), Image.Resampling.LANCZOS)


class PystrayTray:
    def __init__(self, actions: TrayActions) -> None:
        import pystray

        item = pystray.MenuItem
        self._icons = {alert: shield(alert) for alert in (False, True)}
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
