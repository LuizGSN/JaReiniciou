"""Checkbox selection for Manutenção guiada da estação (stdlib only).

The interactive terminal shows only executable items.  The pure state machine
is deliberately separate from Windows/POSIX key reading so navigation,
toggling and scrolling can be unit-tested without a real terminal.
"""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, TextIO

from jareiniciou.cleanup import format_bytes
from jareiniciou.revitalization.actions import actionable
from jareiniciou.revitalization.models import Recommendation
from jareiniciou.terminal_ui import (
    REVIEW_STYLE,
    SAFE_STYLE,
    SELECTED_STYLE,
    colors_enabled,
    enable_windows_ansi,
    highlight_line,
    pad_visible,
    style_text,
    truncate_visible,
)

KeyReader = Callable[[], str]
TerminalSizeFn = Callable[[], Any]


class SelectorUnavailable(RuntimeError):
    """Raised when checkbox selection cannot run; caller falls back."""


@dataclass(slots=True)
class CheckboxSelectorState:
    items: list[Recommendation]
    page_size: int = 10
    selected_ids: set[str] = field(default_factory=set)
    cursor: int = 0
    offset: int = 0
    status: str = ""

    def __post_init__(self) -> None:
        self.page_size = max(1, self.page_size)
        self._ensure_visible()

    @property
    def selected_in_order(self) -> list[str]:
        return [item.id for item in self.items if item.id in self.selected_ids]

    @property
    def visible_items(self) -> list[Recommendation]:
        return self.items[self.offset : self.offset + self.page_size]

    def _ensure_visible(self) -> None:
        if not self.items:
            self.cursor = 0
            self.offset = 0
            return
        self.cursor = min(max(0, self.cursor), len(self.items) - 1)
        if self.cursor < self.offset:
            self.offset = self.cursor
        elif self.cursor >= self.offset + self.page_size:
            self.offset = self.cursor - self.page_size + 1
        max_offset = max(0, len(self.items) - self.page_size)
        self.offset = min(max(0, self.offset), max_offset)

    def handle_key(self, key: str) -> str:
        """Apply one normalized key; return continue/confirm/cancel."""
        normalized = (key or "").lower()
        self.status = ""
        if normalized in ("escape", "esc", "q", "ctrl_c"):
            return "cancel"
        if normalized == "enter":
            return "confirm" if self.selected_ids else "cancel"
        if not self.items:
            return "cancel"
        if normalized in ("up", "k"):
            self.cursor -= 1
        elif normalized in ("down", "j"):
            self.cursor += 1
        elif normalized == "page_up":
            self.cursor -= self.page_size
        elif normalized == "page_down":
            self.cursor += self.page_size
        elif normalized == "home":
            self.cursor = 0
        elif normalized == "end":
            self.cursor = len(self.items) - 1
        elif normalized == "space":
            item = self.items[self.cursor]
            if item.id in self.selected_ids:
                self.selected_ids.remove(item.id)
            else:
                self.selected_ids.add(item.id)
        elif normalized == "s":
            safe_ids = {item.id for item in self.items if item.risk == "seguro"}
            if safe_ids and safe_ids.issubset(self.selected_ids):
                self.selected_ids.difference_update(safe_ids)
                self.status = "Itens seguros desmarcados."
            else:
                self.selected_ids.update(safe_ids)
                self.status = "Somente itens seguros marcados."
        elif normalized == "n":
            self.selected_ids.clear()
            self.status = "Selecao limpa."
        elif normalized == "a":
            self.status = "A nao marca itens revisar em massa; use Espaco item a item."
        self._ensure_visible()
        return "continue"


def _truncate(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def render_checkbox_lines(
    state: CheckboxSelectorState,
    *,
    width: int = 100,
    protected_count: int = 0,
    color: bool = False,
) -> list[str]:
    """Render a fixed-height frame; only executable items are selectable.

    With ``color=True`` exactly one line (the current one) gets a full-width
    colored background plus the ``>`` marker; marked ``[x]`` items that are
    not current are bold green, and the SEGURO/REVISAR label keeps its own
    color. Risk is always readable as text, never by color alone.
    """
    width = max(20, width)
    lines = [
        "[JaReiniciou?] Manutencao guiada - marque o que aplicar (nada pre-marcado)",
        "Setas: navegar | Espaco: marcar/desmarcar | S: seguros | N: limpar",
        "Enter: confirmar | Esc/Q: cancelar sem executar",
        (
            f"Marcados: {len(state.selected_ids)}/{len(state.items)}"
            + (f" | Nao mexer/protegidos: {protected_count} (nao selecionaveis)" if protected_count else "")
        ),
    ]
    item_lines: list[str] = []
    for index, item in enumerate(state.visible_items, start=state.offset):
        is_cursor = index == state.cursor
        is_selected = item.id in state.selected_ids
        cursor = ">" if is_cursor else " "
        checkbox = "x" if is_selected else " "
        risk = "SEGURO " if item.risk == "seguro" else "REVISAR"
        estimate = f" (~{format_bytes(item.estimated_bytes)})" if item.estimated_bytes else ""
        plain = f"{cursor} [{checkbox}] {risk} {item.title}{estimate}"
        if color and is_cursor:
            item_lines.append(highlight_line(plain, width))
        elif color and is_selected:
            item_lines.append(style_text(pad_visible(plain, width), SELECTED_STYLE))
        elif color:
            risk_style = SAFE_STYLE if item.risk == "seguro" else REVIEW_STYLE
            prefix = f"{cursor} [{checkbox}] "
            rest = truncate_visible(f" {item.title}{estimate}", max(0, width - len(prefix) - len(risk)))
            item_lines.append(prefix + style_text(risk, risk_style) + rest)
        else:
            item_lines.append(plain)
    lines.extend(item_lines)
    # Keep frame height stable while scrolling/redrawing.
    while len(lines) < 4 + state.page_size:
        lines.append("")
    if state.items:
        first = state.offset + 1
        last = min(len(state.items), state.offset + state.page_size)
        footer = f"Mostrando {first}-{last} de {len(state.items)}"
    else:
        footer = "Nenhum item executavel."
    if state.status:
        footer += f" | {state.status}"
    lines.append(footer)
    return [line if "\x1b[" in line else _truncate(line, width) for line in lines]


def _enable_windows_ansi() -> bool:
    """Enable VT processing in classic PowerShell/conhost when possible."""
    return enable_windows_ansi()


def _windows_key_reader() -> KeyReader:
    try:
        import msvcrt
    except ImportError as exc:
        raise SelectorUnavailable("msvcrt indisponivel") from exc
    if not _enable_windows_ansi():
        raise SelectorUnavailable("terminal Windows sem suporte ANSI")

    def read_key() -> str:
        char = msvcrt.getwch()
        if char in ("\x00", "\xe0"):
            code = msvcrt.getwch()
            return {
                "H": "up",
                "P": "down",
                "I": "page_up",
                "Q": "page_down",
                "G": "home",
                "O": "end",
            }.get(code, "")
        if char in ("\r", "\n"):
            return "enter"
        if char == "\x03":
            return "ctrl_c"
        if char == "\x1b":
            return "escape"
        if char == " ":
            return "space"
        return char.lower()

    return read_key


def _posix_key_reader(input_stream: TextIO) -> KeyReader:
    try:
        import select
        import termios
        import tty
    except ImportError as exc:
        raise SelectorUnavailable("termios indisponivel") from exc

    fd = input_stream.fileno()
    old_settings = termios.tcgetattr(fd)
    # Bytes read ahead stay queued here. Restoring canonical mode between
    # keys would otherwise swallow a fast/pasted "s<Enter>" confirmation:
    # the Enter would land in line discipline instead of the reader.
    buffer = bytearray()

    def fill(timeout: float | None = None) -> bool:
        if timeout is not None:
            ready, _, _ = select.select([fd], [], [], timeout)
            if not ready:
                return False
        raw = os.read(fd, 32)
        if not raw:
            raise EOFError
        buffer.extend(raw)
        return True

    def read_key() -> str:
        tty.setcbreak(fd)
        try:
            if not buffer:
                fill()
            first = buffer.pop(0)
            char = bytes([first]).decode(errors="ignore")
            if char == "\x1b":
                if len(buffer) < 2:
                    fill(timeout=0.05)
                if len(buffer) < 2:
                    return "escape"
                sequence = bytes(buffer[:2]).decode(errors="ignore")
                if sequence in ("[A", "[B", "[H", "[F", "[5", "[6"):
                    del buffer[:2]
                    if sequence in ("[5", "[6"):
                        if not buffer:
                            fill(timeout=0.05)
                        if buffer[:1] == b"~":
                            del buffer[:1]
                        return "page_up" if sequence == "[5" else "page_down"
                    return {
                        "[A": "up",
                        "[B": "down",
                        "[H": "home",
                        "[F": "end",
                    }[sequence]
                return "escape"
            if char == "\x03":
                return "ctrl_c"
            if char in ("\r", "\n"):
                return "enter"
            if char == " ":
                return "space"
            return char.lower()
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)

    return read_key


def _default_key_reader(input_stream: TextIO) -> KeyReader:
    if sys.platform.startswith("win"):
        return _windows_key_reader()
    return _posix_key_reader(input_stream)


def select_with_checkboxes(
    recommendations: Iterable[Recommendation],
    *,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
    key_reader: KeyReader | None = None,
    terminal_size_fn: TerminalSizeFn = shutil.get_terminal_size,
    use_color: bool | None = None,
) -> list[str]:
    """Run checkbox selection, or raise SelectorUnavailable for fallback."""
    all_items = list(recommendations)
    items = sorted(
        actionable(all_items),
        key=lambda item: 0 if item.risk == "seguro" else 1,
    )
    if not items:
        return []
    stdin = input_stream or sys.stdin
    stdout = output_stream or sys.stdout
    color_forced_off = use_color is False
    if key_reader is None:
        try:
            if not stdin.isatty() or not stdout.isatty():
                raise SelectorUnavailable("stdin/stdout nao sao TTY")
        except (AttributeError, OSError, ValueError) as exc:
            raise SelectorUnavailable("nao foi possivel verificar TTY") from exc
        if use_color is None:
            use_color = colors_enabled(stdout)
        if not use_color:
            # NO_COLOR / TERM=dumb: no ANSI at all; caller uses the numeric
            # textual fallback instead of an in-place redraw.
            raise SelectorUnavailable("cores ANSI desativadas (NO_COLOR/TERM=dumb)")
        key_reader = _default_key_reader(stdin)
    elif use_color is None:
        use_color = colors_enabled(stdout)
    # Explicit use_color=False renders sequential frames with zero ANSI
    # bytes. An injected key reader simulates a terminal, so in-place
    # redraw stays available there even when the capture stream is not TTY.
    ansi_redraw = not color_forced_off

    try:
        size = terminal_size_fn()
        width = int(getattr(size, "columns", 100) or 100)
        height = int(getattr(size, "lines", 24) or 24)
    except Exception:  # noqa: BLE001
        width, height = 100, 24
    page_size = max(3, min(len(items), height - 7)) if height >= 10 else min(3, len(items))
    state = CheckboxSelectorState(items=items, page_size=page_size)
    protected_count = len(all_items) - len(items)

    previous_line_count = 0
    try:
        if ansi_redraw:
            stdout.write("\x1b[?25l")  # hide cursor; ">" + highlight is visible
        while True:
            lines = render_checkbox_lines(
                state, width=width, protected_count=protected_count, color=bool(use_color)
            )
            if ansi_redraw:
                if previous_line_count:
                    stdout.write(f"\x1b[{previous_line_count - 1}A")
                for index, line in enumerate(lines):
                    stdout.write("\r\x1b[2K" + line)
                    if index < len(lines) - 1:
                        stdout.write("\r\n")
                previous_line_count = len(lines)
            else:
                stdout.write("\n".join(lines) + "\n")
            stdout.flush()

            try:
                key = key_reader()
            except (EOFError, KeyboardInterrupt):
                return []
            except Exception as exc:  # noqa: BLE001
                raise SelectorUnavailable(f"leitura de tecla falhou: {exc}") from exc
            action = state.handle_key(key)
            if action == "cancel":
                return []
            if action == "confirm":
                return state.selected_in_order
    finally:
        try:
            stdout.write("\x1b[?25h\r\n" if ansi_redraw else "\n")
            stdout.flush()
        except Exception:  # noqa: BLE001
            pass
