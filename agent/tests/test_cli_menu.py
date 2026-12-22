"""Tests for the interactive PT-BR start menu (no real actions executed)."""

from __future__ import annotations

import argparse
import builtins
import io
import time
from collections.abc import Iterator

import pytest

from jareiniciou import cli
from jareiniciou.terminal_ui import ActivityIndicator


def _input_from(choices: list[str]):
    iterator: Iterator[str] = iter(choices)
    prompts: list[str] = []

    def fake_input(prompt: str = "") -> str:
        prompts.append(prompt)
        return next(iterator)

    return fake_input, prompts


def test_menu_lists_all_options_and_exit_runs_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    called: list[str] = []
    for name in (
        "_handle_run",
        "_handle_revitalize",
        "_handle_clean",
        "_handle_fix_dns",
        "_handle_fix_spooler",
        "_handle_clean_print_drivers",
    ):
        monkeypatch.setattr(cli, name, lambda *a, _n=name, **k: called.append(_n) or 0)

    fake_input, prompts = _input_from(["0", "s"])
    assert cli._run_interactive_menu(input_fn=fake_input) == 0

    out = capsys.readouterr().out
    assert cli.MENU_TEXT in out
    for label in (
        "Diagnóstico",
        "1  Diagnóstico da estação",
        "Manutenção",
        "2  Manutenção guiada da estação",
        "Correções rápidas",
        "3  Limpeza segura",
        "4  Corrigir DNS",
        "5  Fila de impressão",
        "6  Drivers de impressão órfãos",
        "Sair",
        "0  Sair",
        "↑/↓ ou J/K: navegar | Enter: escolher | 1–6: atalho | Esc/Q: sair",
    ):
        assert label in out
    assert prompts == [cli.MENU_PROMPT, "Deseja sair? [s/N]: "]
    assert called == []


def test_menu_choices_dispatch_to_handlers_with_safe_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, argparse.Namespace | None]] = []

    def recorder(name: str):
        def handler(args: argparse.Namespace | None = None, **kwargs) -> int:
            calls.append((name, args))
            return 0

        return handler

    monkeypatch.setattr(cli, "_handle_run", recorder("run"))
    monkeypatch.setattr(cli, "_handle_revitalize", recorder("revitalize"))
    monkeypatch.setattr(cli, "_handle_clean", recorder("clean"))
    monkeypatch.setattr(cli, "_handle_fix_dns", recorder("fix-dns"))
    monkeypatch.setattr(cli, "_handle_fix_spooler", recorder("fix-spooler"))
    monkeypatch.setattr(cli, "_handle_clean_print_drivers", recorder("clean-print-drivers"))

    fake_input, prompts = _input_from(
        ["1", "s", "2", "sim", "3", "y", "4", "yes", "5", "s", "6", "s", "0", "s"]
    )
    assert cli._run_interactive_menu(input_fn=fake_input) == 0

    assert [name for name, _ in calls] == [
        "run",
        "revitalize",
        "clean",
        "fix-dns",
        "fix-spooler",
        "clean-print-drivers",
    ]
    assert prompts[1] == "Deseja executar Diagnóstico da estação? [s/N]: "
    assert prompts[3] == "Deseja executar Manutenção guiada da estação? [s/N]: "
    assert prompts[-1] == "Deseja sair? [s/N]: "

    run_args = calls[0][1]
    assert run_args is not None
    assert vars(run_args) == {
        "command": "run",
        "config": None,
        "out_dir": "output",
        "unit": None,
        "sanitize": False,
        "upload": False,
        "server": None,
        "api_key": None,
        "allow_conflict": False,
        "profile": "full",
    }

    guided_args = calls[1][1]
    assert guided_args is not None
    assert guided_args.dry_run is False
    assert guided_args.yes_safe is False
    assert guided_args.out_dir == "output"
    assert guided_args.sanitize is False
    assert guided_args.skip_dism is False
    assert guided_args.dism_timeout == cli.MENU_DISM_TIMEOUT_SEC == 120.0
    assert guided_args.max_review_programs == 15
    assert guided_args.min_age_hours == 24.0

    clean_args = calls[2][1]
    assert clean_args is not None
    assert vars(clean_args) == {
        "command": "clean",
        "dry_run": False,
        "min_age_hours": 24.0,
        "yes": False,
    }

    dns_args = calls[3][1]
    assert dns_args is not None
    assert vars(dns_args) == {"command": "fix-dns", "config": None}
    assert calls[4][1] is None

    drivers_args = calls[5][1]
    assert drivers_args is not None
    assert vars(drivers_args) == {
        "command": "clean-print-drivers",
        "dry_run": False,
        "yes": False,
    }


def test_menu_invalid_and_enter_repeat_without_running_anything(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        cli, "_dispatch_menu_choice", lambda choice: pytest.fail("não deveria executar")
    )
    fake_input, _ = _input_from(["", "9", "abc", "0", "s"])
    assert cli._run_interactive_menu(input_fn=fake_input) == 0
    out = capsys.readouterr().out
    assert out.count("Opção inválida") == 3
    assert out.count(cli.MENU_TEXT) == 4


def test_menu_returns_after_action(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setattr(cli, "_handle_fix_dns", lambda args: 0)
    fake_input, _ = _input_from(["4", "s", "0", "s"])
    assert cli._run_interactive_menu(input_fn=fake_input) == 0
    assert capsys.readouterr().out.count(cli.MENU_TEXT) == 2


def test_menu_eof_exits_cleanly() -> None:
    def eof_input(prompt: str = "") -> str:
        raise EOFError

    assert cli._run_interactive_menu(input_fn=eof_input) == 0


def test_menu_ctrl_c_exits_with_130() -> None:
    def interrupt_input(prompt: str = "") -> str:
        raise KeyboardInterrupt

    assert cli._run_interactive_menu(input_fn=interrupt_input) == 130


def test_main_without_args_and_without_tty_prints_help_and_returns_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "_is_interactive_terminal", lambda: False)
    monkeypatch.setattr(
        "builtins.input", lambda prompt="": pytest.fail("não deveria esperar input")
    )
    assert cli.main([]) == 2
    captured = capsys.readouterr()
    assert "Menu inicial indisponível sem terminal interativo" in captured.err
    assert "menu inicial" in captured.out
    assert "revitalize" in captured.out


def test_main_without_args_in_tty_opens_menu(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_is_interactive_terminal", lambda: True)
    monkeypatch.setattr(cli, "_run_interactive_menu", lambda: 0)
    assert cli.main([]) == 0


def test_help_mentions_menu_and_revitalize_subcommand_still_parses() -> None:
    parser = cli.build_parser()
    help_text = parser.format_help()
    assert "Sem comando, em terminal interativo, abre o menu inicial" in help_text
    assert "espera até 120 segundos pela análise DISM" in help_text
    assert "comando revitalize, o padrão é 30 segundos" in help_text

    args = parser.parse_args(["revitalize", "--dry-run"])
    assert args.command == "revitalize"
    assert args.dry_run is True
    assert args.yes_safe is False
    assert args.out_dir == "output"
    assert args.sanitize is False
    assert args.skip_dism is False
    assert args.dism_timeout == 30.0


def test_revitalize_subcommand_dispatch_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[argparse.Namespace] = []
    monkeypatch.setattr(cli, "_handle_revitalize", lambda args: seen.append(args) or 0)
    assert cli.main(["revitalize", "--dry-run", "--skip-dism"]) == 0
    assert len(seen) == 1
    assert seen[0].dry_run is True
    assert seen[0].skip_dism is True


def test_render_menu_exactly_one_highlighted_line_with_marker() -> None:
    lines = cli.render_menu_lines(1, width=78, color=True)
    highlighted = [line for line in lines if "47m" in line]
    assert len(highlighted) == 1
    assert highlighted[0].startswith("\x1b[1;30;47m> 2  Manutenção guiada da estação")
    # Full-width background: visible text padded to the frame width.
    assert len(highlighted[0].replace("\x1b[1;30;47m", "").replace("\x1b[0m", "")) == 78
    assert sum(1 for line in lines if line.lstrip("\x1b[0123456789;m").startswith(">")) == 1


def test_render_menu_plain_has_marker_and_no_ansi() -> None:
    lines = cli.render_menu_lines(1, width=60, color=False)
    assert "\x1b[" not in "\n".join(lines)
    assert any(line.startswith("> 2  Manutenção guiada") for line in lines)
    assert all(len(line) <= 60 for line in lines)


def test_render_menu_narrow_terminal_does_not_wrap() -> None:
    lines = cli.render_menu_lines(0, width=32, color=True)
    for line in lines:
        visible = line.replace("\x1b[1;30;47m", "").replace("\x1b[1;36m", "").replace("\x1b[0m", "")
        assert len(visible) <= 32


def test_arrow_menu_navigation_enter_shortcut_and_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    dispatched: list[str] = []
    monkeypatch.setattr(cli, "_dispatch_menu_choice", lambda choice, **kwargs: dispatched.append(choice) or 0)
    keys = iter(["down", "enter", "s", "enter", "4", "s", "enter", "q"])
    output = io.StringIO()
    result = cli._run_interactive_menu(
        key_reader=lambda: next(keys), output_stream=output, use_color=True
    )
    assert result == 0
    # down -> guided maintenance via Enter+confirmation; 4 is a shortcut.
    assert dispatched == ["2", "4"]
    rendered = output.getvalue()
    assert rendered.count("47m") >= 3  # one highlighted line per frame
    assert "> 2  Manutenção guiada da estação" in rendered
    assert "> 4  Corrigir DNS" in rendered  # cursor follows the shortcut, menu returns
    assert "Deseja executar Manutenção guiada da estação? [s/N]: s" in rendered


def test_arrow_menu_esc_and_q_exit_without_confirmation_or_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        cli, "_dispatch_menu_choice", lambda choice: pytest.fail("não deveria executar")
    )
    for key in ("escape", "q"):
        output = io.StringIO()
        assert (
            cli._run_interactive_menu(
                key_reader=lambda k=key: k, output_stream=output, use_color=True
            )
            == 0
        )


def test_arrow_menu_without_color_has_no_ansi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_dispatch_menu_choice", lambda choice, **kwargs: 0)
    keys = iter(["down", "enter", "s", "enter", "0", "s", "enter"])
    output = io.StringIO()
    assert (
        cli._run_interactive_menu(
            key_reader=lambda: next(keys), output_stream=output, use_color=False
        )
        == 0
    )
    assert "\x1b[" not in output.getvalue()
    assert "> 2  Manutenção guiada" in output.getvalue()
    assert "Deseja sair? [s/N]: s" in output.getvalue()


def test_no_color_env_disables_ansi(monkeypatch: pytest.MonkeyPatch) -> None:
    from jareiniciou.terminal_ui import colors_enabled

    class FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    assert colors_enabled(FakeTTY(), environ={}) is True
    assert colors_enabled(FakeTTY(), environ={"NO_COLOR": "1"}) is False
    assert colors_enabled(FakeTTY(), environ={"NO_COLOR": ""}) is False
    assert colors_enabled(FakeTTY(), environ={"TERM": "dumb"}) is False
    assert colors_enabled(io.StringIO(), environ={}) is False  # non-TTY


@pytest.mark.parametrize("answer", ["", "n", "não", "\x1b"])
def test_text_menu_confirmation_cancel_never_dispatches(answer: str) -> None:
    dispatched: list[str] = []
    # _dispatch is patched through a module attribute replacement below.
    import unittest.mock as mock

    with mock.patch.object(
        cli, "_dispatch_menu_choice", lambda choice, **kwargs: dispatched.append(choice)
    ):
        fake_input, prompts = _input_from(["2", answer, "0", "s"])
        assert cli._run_interactive_menu(input_fn=fake_input) == 0
    assert dispatched == []
    assert prompts[1] == "Deseja executar Manutenção guiada da estação? [s/N]: "


def test_text_menu_exit_confirmation_can_be_cancelled() -> None:
    fake_input, prompts = _input_from(["0", "", "0", "n", "0", "sim"])
    assert cli._run_interactive_menu(input_fn=fake_input) == 0
    assert prompts.count("Deseja sair? [s/N]: ") == 3


@pytest.mark.parametrize(
    "keys",
    [
        ["enter", "enter"],  # empty answer
        ["enter", "n", "enter"],
        ["enter", "escape"],
        ["2", "escape"],  # shortcut also confirms; Esc cancels
    ],
)
def test_arrow_menu_confirmation_cancel_never_dispatches(
    monkeypatch: pytest.MonkeyPatch, keys: list[str]
) -> None:
    monkeypatch.setattr(
        cli, "_dispatch_menu_choice", lambda choice, **kwargs: pytest.fail("não executar")
    )
    sequence = iter([*keys, "q"])
    output = io.StringIO()
    assert (
        cli._run_interactive_menu(
            key_reader=lambda: next(sequence), output_stream=output, use_color=True
        )
        == 0
    )
    assert "Deseja executar" in output.getvalue()
    assert "Cancelado; nada foi executado." in output.getvalue()


def test_arrow_menu_exit_shortcut_asks_confirmation() -> None:
    sequence = iter(["0", "n", "enter", "0", "s", "enter"])
    output = io.StringIO()
    assert (
        cli._run_interactive_menu(
            key_reader=lambda: next(sequence), output_stream=output, use_color=True
        )
        == 0
    )
    assert output.getvalue().count("Deseja sair? [s/N]: ") == 2
    assert "Saída cancelada." in output.getvalue()


def test_activity_spinner_shows_elapsed_and_clears_line() -> None:
    stream = io.StringIO()
    now = [100.0]
    activity = ActivityIndicator(
        stream, mode="animate", interval=0.01, clock=lambda: now[0]
    )
    activity.start("Diagnóstico da estação")
    now[0] += 3.2
    time.sleep(0.035)
    activity.stop()
    rendered = stream.getvalue()
    assert "Diagnóstico da estação... 00:03" in rendered
    assert "\r\x1b[2K" in rendered  # spinner line cleared
    assert "Concluído: Diagnóstico da estação (00:03)." in rendered
    assert "%" not in rendered
    assert activity.running is False


def test_activity_text_mode_has_initial_final_and_no_ansi() -> None:
    stream = io.StringIO()
    activity = ActivityIndicator(stream, mode="text", clock=lambda: 10.0)
    with activity.phase("Corrigir DNS"):
        pass
    rendered = stream.getvalue()
    assert "Em andamento: Corrigir DNS... aguarde." in rendered
    assert "Concluído: Corrigir DNS (00:00)." in rendered
    assert "\x1b[" not in rendered


def test_activity_phase_ctrl_c_stops_and_reports_interrupted() -> None:
    stream = io.StringIO()
    activity = ActivityIndicator(stream, mode="animate", interval=0.01)
    with pytest.raises(KeyboardInterrupt):
        with activity.phase("Manutenção guiada da estação — coletando e analisando"):
            raise KeyboardInterrupt
    assert activity.running is False
    assert "Interrompido: Manutenção guiada da estação" in stream.getvalue()


def test_activity_coordinate_io_pauses_for_input_and_keeps_output_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = io.StringIO()
    activity = ActivityIndicator(stream, mode="animate", interval=0.01)
    seen: dict[str, bool] = {}

    def fake_input(prompt: str = "") -> str:
        seen["paused"] = activity.paused
        return "s"

    monkeypatch.setattr(builtins, "input", fake_input)
    activity.start("Limpeza segura")
    with activity.coordinate_io():
        print("preview da limpeza")
        assert input("Confirmar? [s/N]: ") == "s"
        seen["resumed"] = not activity.paused
    activity.stop()
    assert seen == {"paused": True, "resumed": True}
    assert "preview da limpeza" in stream.getvalue()


def test_dispatch_shows_running_feedback(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(args):
        print("resultado do DNS")
        return 0

    monkeypatch.setattr(cli, "_handle_fix_dns", handler)
    stream = io.StringIO()
    activity = ActivityIndicator(stream, mode="text")
    assert cli._dispatch_menu_choice("4", activity=activity, output_stream=stream) == 0
    rendered = stream.getvalue()
    assert "Em andamento: Corrigir DNS... aguarde." in rendered
    assert "resultado do DNS" in rendered
    assert "Concluído: Corrigir DNS" in rendered
    assert "\x1b[" not in rendered


def test_menu_ctrl_c_during_action_returns_to_menu(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(choice, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_dispatch_menu_choice", interrupted)
    sequence = iter(["4", "s", "enter", "q"])
    output = io.StringIO()
    assert (
        cli._run_interactive_menu(
            key_reader=lambda: next(sequence), output_stream=output, use_color=True
        )
        == 0
    )
    assert "Opção interrompida; voltando ao menu." in output.getvalue()
