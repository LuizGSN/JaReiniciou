"""Checkbox selector state, rendering, key decoding and fallback tests."""

from __future__ import annotations

import io
import os
import sys
import types
from collections import namedtuple

import pytest

from jareiniciou.revitalization.models import Recommendation
from jareiniciou.revitalization.selector import (
    CheckboxSelectorState,
    SelectorUnavailable,
    _posix_key_reader,
    _windows_key_reader,
    render_checkbox_lines,
    select_with_checkboxes,
)


def rec(item_id: str, risk: str = "revisar", action: str | None = "delete_path") -> Recommendation:
    return Recommendation(
        id=item_id,
        title=f"Item {item_id}",
        evidence="evidencia",
        risk=risk,  # type: ignore[arg-type]
        action_kind=action,
        estimated_bytes=1024,
    )


def test_navigation_toggle_and_cancel() -> None:
    state = CheckboxSelectorState(items=[rec("a", "seguro"), rec("b"), rec("c")], page_size=2)
    assert state.selected_ids == set()  # nothing pre-checked
    assert state.handle_key("space") == "continue"
    assert state.selected_in_order == ["a"]
    assert state.handle_key("down") == "continue"
    assert state.handle_key("space") == "continue"
    assert state.selected_in_order == ["a", "b"]
    assert state.handle_key("space") == "continue"  # toggle off
    assert state.selected_in_order == ["a"]
    assert state.handle_key("up") == "continue"
    assert state.cursor == 0
    assert state.handle_key("escape") == "cancel"
    assert state.handle_key("q") == "cancel"


def test_enter_confirms_only_when_something_marked() -> None:
    state = CheckboxSelectorState(items=[rec("a", "seguro")])
    assert state.handle_key("enter") == "cancel"
    state.handle_key("space")
    assert state.handle_key("enter") == "confirm"


def test_s_toggles_only_safe_and_n_clears() -> None:
    state = CheckboxSelectorState(
        items=[rec("a", "seguro"), rec("b", "seguro"), rec("c"), rec("d")]
    )
    state.handle_key("down")
    state.handle_key("down")
    state.handle_key("space")  # manually mark one revisar
    state.handle_key("s")
    assert state.selected_in_order == ["a", "b", "c"]
    state.handle_key("s")  # all safe selected -> unmark safe only
    assert state.selected_in_order == ["c"]
    state.handle_key("a")  # never bulk-marks revisar
    assert state.selected_in_order == ["c"]
    state.handle_key("n")
    assert state.selected_ids == set()


def test_scrolling_keeps_cursor_visible() -> None:
    items = [rec(str(i)) for i in range(25)]
    state = CheckboxSelectorState(items=items, page_size=5)
    for _ in range(10):
        state.handle_key("down")
    assert state.cursor == 10
    assert state.offset == 6
    assert [item.id for item in state.visible_items] == ["6", "7", "8", "9", "10"]
    state.handle_key("page_down")
    assert state.cursor == 15
    assert state.offset == 11
    state.handle_key("end")
    assert state.cursor == 24
    assert state.offset == 20
    state.handle_key("home")
    assert state.cursor == 0
    assert state.offset == 0


def test_render_shows_checkboxes_cursor_and_risk() -> None:
    state = CheckboxSelectorState(items=[rec("a", "seguro"), rec("b")], page_size=2)
    state.handle_key("space")
    lines = render_checkbox_lines(state, width=80, protected_count=3)
    text = "\n".join(lines)
    assert "> [x] SEGURO" in text
    assert "  [ ] REVISAR" in text
    assert "Espaco: marcar/desmarcar" in text
    assert "Nao mexer/protegidos: 3" in text


def test_select_with_checkboxes_only_executable_and_redraws() -> None:
    recommendations = [
        rec("review"),
        rec("safe", "seguro"),
        rec("protected", "nao_mexer", None),
        rec("info", "revisar", None),
    ]
    keys = iter(["space", "down", "space", "enter"])
    output = io.StringIO()
    size = namedtuple("Size", ["columns", "lines"])(80, 12)
    selected = select_with_checkboxes(
        recommendations,
        key_reader=lambda: next(keys),
        output_stream=output,
        terminal_size_fn=lambda: size,
    )
    assert selected == ["safe", "review"]  # sorted seguro first
    rendered = output.getvalue()
    assert "[x] SEGURO" in rendered
    assert "Item protected" not in rendered
    assert "Item info" not in rendered
    assert "\x1b[" in rendered  # ANSI redraw, no endless duplicated frames


def test_select_with_checkboxes_cancel_returns_empty() -> None:
    output = io.StringIO()
    selected = select_with_checkboxes(
        [rec("a", "seguro")],
        key_reader=lambda: "escape",
        output_stream=output,
    )
    assert selected == []


def test_non_tty_raises_for_numeric_fallback() -> None:
    with pytest.raises(SelectorUnavailable):
        select_with_checkboxes(
            [rec("a", "seguro")],
            input_stream=io.StringIO(),
            output_stream=io.StringIO(),
        )


def test_windows_key_reader_decodes_arrows_space_enter_escape(monkeypatch: pytest.MonkeyPatch) -> None:
    chars = iter(["\xe0", "P", "\x00", "H", " ", "\r", "\x1b", "q"])
    fake_msvcrt = types.SimpleNamespace(getwch=lambda: next(chars))
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    monkeypatch.setattr(
        "jareiniciou.revitalization.selector._enable_windows_ansi", lambda: True
    )
    read_key = _windows_key_reader()
    assert [read_key() for _ in range(6)] == [
        "down",
        "up",
        "space",
        "enter",
        "escape",
        "q",
    ]


def test_render_color_exactly_one_highlight_and_marked_distinct_from_cursor() -> None:
    state = CheckboxSelectorState(items=[rec("a", "seguro"), rec("b"), rec("c")], page_size=3)
    state.handle_key("space")  # mark a (seguro)
    state.handle_key("down")  # cursor on b; a stays marked, not current
    lines = render_checkbox_lines(state, width=80, color=True)
    highlighted = [line for line in lines if "47m" in line]
    assert len(highlighted) == 1
    assert highlighted[0].startswith("\x1b[1;30;47m> [ ] REVISAR Item b")
    marked = [line for line in lines if "[x] SEGURO" in line and "Item a" in line]
    assert len(marked) == 1
    assert "\x1b[1;32m" in marked[0]  # marked color, distinct from cursor bg
    assert "47m" not in marked[0]
    # Unmarked revisar keeps readable text label with its own color.
    review = [line for line in lines if "REVISAR" in line and "Item c" in line]
    assert "\x1b[33m" in review[0]


def test_render_plain_no_ansi_and_marker_present() -> None:
    state = CheckboxSelectorState(items=[rec("a", "seguro"), rec("b")], page_size=2)
    state.handle_key("down")
    lines = render_checkbox_lines(state, width=80, color=False)
    assert "\x1b[" not in "\n".join(lines)
    assert any(line.startswith("> [ ] REVISAR") for line in lines)


def test_select_with_color_marks_and_redraws_in_place() -> None:
    keys = iter(["space", "down", "enter"])
    output = io.StringIO()
    size = namedtuple("Size", ["columns", "lines"])(80, 12)
    selected = select_with_checkboxes(
        [rec("a", "seguro"), rec("b")],
        key_reader=lambda: next(keys),
        output_stream=output,
        terminal_size_fn=lambda: size,
        use_color=True,
    )
    assert selected == ["a"]
    rendered = output.getvalue()
    assert "47m" in rendered  # current line highlighted
    assert "\x1b[1;32m" in rendered  # marked [x] in its own color
    assert "\x1b[" in rendered and "A" in rendered  # cursor-up redraw, no duplicated frames


def test_select_without_color_has_zero_ansi() -> None:
    keys = iter(["space", "enter"])
    output = io.StringIO()
    selected = select_with_checkboxes(
        [rec("a", "seguro")],
        key_reader=lambda: next(keys),
        output_stream=output,
        use_color=False,
    )
    assert selected == ["a"]
    assert "\x1b[" not in output.getvalue()
    assert "> [x] SEGURO" in output.getvalue()


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX PTY")
def test_posix_key_reader_buffers_fast_confirmation_enter() -> None:
    import pty

    master, slave = pty.openpty()
    try:
        with os.fdopen(slave, "r", closefd=False) as stream:
            read_key = _posix_key_reader(stream)
            os.write(master, b"s\r\x1b[B")
            assert [read_key(), read_key(), read_key()] == ["s", "enter", "down"]
    finally:
        os.close(master)
        os.close(slave)
