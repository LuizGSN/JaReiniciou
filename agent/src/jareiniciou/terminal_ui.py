"""Shared terminal styling helpers (standard library only).

Color is an aid, never the only signal: callers always keep a text marker
(``>``), checkbox (``[x]``) and risk label. ``NO_COLOR`` (any value, per
https://no-color.org) and ``TERM=dumb`` disable ANSI styling entirely, as
does a non-TTY output stream.
"""

from __future__ import annotations

import builtins
import contextlib
import io
import os
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from types import TracebackType
from typing import Any, TextIO

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
# Current line: bold black on white, as requested for maximum contrast in
# PowerShell, Windows Terminal and POSIX terminals, in light or dark themes.
CURSOR_STYLE = "\x1b[1;30;47m"
CURSOR_BG = "\x1b[47m"
SELECTED_STYLE = "\x1b[1;32m"  # marked [x] items (not current): bold green
SAFE_STYLE = "\x1b[32m"  # SEGURO label: green
REVIEW_STYLE = "\x1b[33m"  # REVISAR label: yellow
HEADING_STYLE = "\x1b[1;36m"  # group headings: bold cyan (no background)


def colors_enabled(stream: TextIO, environ: Mapping[str, str] | None = None) -> bool:
    """True when ANSI color may be emitted to ``stream``."""
    env = os.environ if environ is None else environ
    if "NO_COLOR" in env:
        return False
    if env.get("TERM", "").lower() == "dumb":
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def enable_windows_ansi() -> bool:
    """Enable VT processing in classic PowerShell/conhost when possible."""
    if not sys.platform.startswith("win"):
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_virtual_terminal = 0x0004
        if mode.value & enable_virtual_terminal:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_virtual_terminal))
    except Exception:  # noqa: BLE001 - caller falls back to plain text
        return False


def truncate_visible(text: str, width: int) -> str:
    """Truncate plain text to ``width`` columns with an ellipsis."""
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def pad_visible(text: str, width: int) -> str:
    """Truncate/pad plain text to exactly ``width`` columns."""
    return truncate_visible(text, width).ljust(max(0, width))


def highlight_line(text: str, width: int) -> str:
    """Current-line rendering: full-width colored background + bold."""
    return f"{CURSOR_STYLE}{pad_visible(text, width)}{RESET}"


def style_text(text: str, style: str) -> str:
    return f"{style}{text}{RESET}"


def format_elapsed(seconds: float) -> str:
    """Format elapsed time as MM:SS (or H:MM:SS), never as a percentage."""
    total = max(0, int(seconds))
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


class _CoordinatedStream(io.TextIOBase):
    """Stdout/stderr proxy that never writes over the spinner line."""

    def __init__(self, activity: ActivityIndicator, target: TextIO) -> None:
        super().__init__()
        self._activity = activity
        self._target = target

    @property
    def encoding(self) -> str:  # type: ignore[override]
        return getattr(self._target, "encoding", "utf-8") or "utf-8"

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        try:
            return bool(self._target.isatty())
        except (AttributeError, OSError, ValueError):
            return False

    def write(self, text: str) -> int:  # type: ignore[override]
        if text:
            self._activity._write_raw(text, self._target)
        return len(text)

    def flush(self) -> None:
        try:
            self._target.flush()
        except Exception:  # noqa: BLE001
            pass


class ActivityIndicator:
    """Spinner + elapsed-time feedback for work that may look frozen.

    Modes:
    - ``animate``: redraw one spinner line in place (ANSI/TTY only).
    - ``text``: print an initial and a final line, with no ANSI codes
      (``NO_COLOR``/``TERM=dumb`` interactive terminals).
    - ``silent``: no output (non-TTY automation).
    - ``auto``: animate when colors are enabled, text on a colorless TTY,
      silent otherwise.

    The indicator pauses around user input (see :meth:`coordinate_io` and
    :meth:`pause`) so it never animates while the technician is being
    asked something, and it always stops/clears its line on success,
    failure or Ctrl+C. No percentage is ever shown: collection/DISM time
    is not predictable enough to fake progress.
    """

    FRAMES = ("|", "/", "-", "\\")

    def __init__(
        self,
        stream: TextIO | None = None,
        *,
        mode: str = "auto",
        interval: float = 0.25,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.stream: TextIO = stream if stream is not None else sys.stdout
        if mode == "auto":
            if colors_enabled(self.stream):
                mode = "animate"
            else:
                try:
                    mode = "text" if self.stream.isatty() else "silent"
                except (AttributeError, OSError, ValueError):
                    mode = "silent"
        if mode not in ("animate", "text", "silent"):
            raise ValueError(f"Modo de atividade desconhecido: {mode!r}")
        self.mode = mode
        self.interval = max(0.01, interval)
        self._clock = clock
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._label = ""
        self._started_at = 0.0
        self._frame_index = 0
        self._running = False
        self._paused = False
        self._line_dirty = False

    @property
    def running(self) -> bool:
        return self._running

    @property
    def paused(self) -> bool:
        return self._paused

    def elapsed(self) -> float:
        return max(0.0, self._clock() - self._started_at) if self._running else 0.0

    # -- low-level rendering (callers hold the lock) ---------------------
    def _clear_line_locked(self) -> None:
        if self.mode == "animate":
            try:
                self.stream.write("\r\x1b[2K")
                self.stream.flush()
            except Exception:  # noqa: BLE001
                pass

    def _draw_locked(self) -> None:
        if self.mode != "animate" or not self._running or self._paused:
            return
        frame = self.FRAMES[self._frame_index % len(self.FRAMES)]
        text = f"{frame} {self._label}... {format_elapsed(self.elapsed())}"
        try:
            width = 100
            self.stream.write("\r\x1b[2K" + truncate_visible(text, width))
            self.stream.flush()
        except Exception:  # noqa: BLE001
            pass

    def _animate_loop(self) -> None:
        while not self._stop_event.wait(self.interval):
            with self._lock:
                if not self._running:
                    return
                if not self._paused and not self._line_dirty:
                    self._frame_index += 1
                    self._draw_locked()

    # -- lifecycle --------------------------------------------------------
    def start(self, label: str) -> ActivityIndicator:
        """Start feedback for ``label``; safe to reuse after ``stop``."""
        if self._running:
            self.stop()
        with self._lock:
            self._label = label
            self._started_at = self._clock()
            self._frame_index = 0
            self._running = True
            self._paused = False
            self._line_dirty = False
            self._stop_event = threading.Event()
            if self.mode == "text":
                self.stream.write(f"[JaReiniciou?] Em andamento: {label}... aguarde.\n")
                self.stream.flush()
            elif self.mode == "animate":
                self._draw_locked()
                self._thread = threading.Thread(
                    target=self._animate_loop,
                    name="jareiniciou-activity",
                    daemon=True,
                )
                self._thread.start()
        return self

    def stop(self, *, status: str = "concluído") -> float:
        """Stop feedback, clear the spinner line and report elapsed time."""
        thread: threading.Thread | None = None
        with self._lock:
            if not self._running:
                return 0.0
            elapsed = self.elapsed()
            label = self._label
            self._running = False
            self._paused = False
            self._stop_event.set()
            thread = self._thread
            self._thread = None
            if self.mode == "animate":
                self._clear_line_locked()
            if self.mode in ("animate", "text"):
                if status == "concluído":
                    message = f"[JaReiniciou?] Concluído: {label} ({format_elapsed(elapsed)})."
                elif status == "interrompido":
                    message = (
                        f"[JaReiniciou?] Interrompido: {label} "
                        f"após {format_elapsed(elapsed)}."
                    )
                else:
                    message = (
                        f"[JaReiniciou?] Não concluído: {label} "
                        f"após {format_elapsed(elapsed)}."
                    )
                try:
                    self.stream.write(message + "\n")
                    self.stream.flush()
                except Exception:  # noqa: BLE001
                    pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        return elapsed

    @contextlib.contextmanager
    def phase(self, label: str) -> Iterator[ActivityIndicator]:
        """Run one labelled phase; always stops, even on Ctrl+C/error."""
        self.start(label)
        try:
            yield self
        except KeyboardInterrupt:
            self.stop(status="interrompido")
            raise
        except BaseException:
            self.stop(status="falhou")
            raise
        else:
            self.stop()

    def __enter__(self) -> ActivityIndicator:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if exc_type is not None and issubclass(exc_type, KeyboardInterrupt):
            self.stop(status="interrompido")
        elif exc_type is not None:
            self.stop(status="falhou")
        else:
            self.stop()

    # -- coordination with handler output/input ---------------------------
    def pause(self) -> None:
        """Freeze/clear the spinner while waiting for the technician."""
        with self._lock:
            if self._running and not self._paused:
                self._paused = True
                self._clear_line_locked()

    def resume(self) -> None:
        with self._lock:
            if self._running and self._paused:
                self._paused = False
                self._draw_locked()

    def write_line(
        self,
        text: str = "",
        *,
        output_fn: Callable[..., Any] | None = None,
    ) -> None:
        """Print one line without interlacing it with the spinner."""
        with self._lock:
            animate = self.mode == "animate" and self._running and not self._paused
            if animate:
                self._clear_line_locked()
            if output_fn is not None:
                output_fn(text)
            else:
                self.stream.write(text + "\n")
                self.stream.flush()
            if animate:
                self._draw_locked()

    def _write_raw(self, text: str, target: TextIO) -> None:
        with self._lock:
            animate = self.mode == "animate" and self._running and not self._paused
            if animate and not self._line_dirty:
                self._clear_line_locked()
            target.write(text)
            target.flush()
            if animate:
                if text.endswith("\n"):
                    self._line_dirty = False
                    self._draw_locked()
                else:
                    self._line_dirty = True

    @contextlib.contextmanager
    def coordinate_io(self) -> Iterator[None]:
        """Route handler print/input around the spinner.

        ``print`` output clears/redraws the spinner line instead of
        interlacing with it; ``input`` pauses the animation entirely
        while the technician answers an internal confirmation.
        """
        original_input = builtins.input
        # Handler stdout belongs on the same stream as the indicator
        # (sys.stdout in production; an injected stream in tests/menu).
        real_stdout = self.stream
        real_stderr = sys.stderr

        def coordinated_input(prompt: str = "") -> str:
            self.pause()
            if prompt:
                real_stdout.write(prompt)
                real_stdout.flush()
            try:
                answer = original_input("")
            except KeyboardInterrupt:
                # Phase/menu cleanup reports the interruption; do not
                # restart the animation on the way out.
                raise
            self.resume()
            return answer

        builtins.input = coordinated_input  # type: ignore[misc]
        try:
            with (
                contextlib.redirect_stdout(_CoordinatedStream(self, real_stdout)),
                contextlib.redirect_stderr(_CoordinatedStream(self, real_stderr)),
            ):
                yield
        finally:
            builtins.input = original_input  # type: ignore[misc]
