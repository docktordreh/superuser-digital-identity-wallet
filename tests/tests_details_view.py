from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

import superuser_digital_identity_wallet.tui.details as details_mod
from superuser_digital_identity_wallet.models import DetailPanel, StoredCredential
from superuser_digital_identity_wallet.tui.details import CredentialDetailsView


class _FakeWin:
    def __init__(self, max_y: int = 40, max_x: int = 160, keys: list[int] | None = None):
        self._max_y = max_y
        self._max_x = max_x
        self._keys = list(keys or [])
        self.calls: list[tuple[str, tuple]] = []

    def addstr(self, *args):
        self.calls.append(("addstr", args))

    def addch(self, *args):
        self.calls.append(("addch", args))

    def getmaxyx(self):
        return self._max_y, self._max_x

    def refresh(self):
        self.calls.append(("refresh", tuple()))

    def getch(self):
        return self._keys.pop(0) if self._keys else ord("q")

    def erase(self):
        self.calls.append(("erase", tuple()))

    def keypad(self, enabled: bool):
        self.calls.append(("keypad", (enabled,)))


def _credential() -> StoredCredential:
    return StoredCredential(
        id="cred-1",
        label="Alice",
        format="sd-jwt-vc",
        credential="raw",
        holder_private_key_pem="pem",
        received_at="2026-02-06T12:00:00+00:00",
        offer_uri="openid-credential-offer://example",
    )


def _decoded() -> dict:
    return {
        "raw": "issuer~disc~kb",
        "issuer_jwt": "a.b.sig-issuer",
        "kb_jwt_raw": "c.d.sig-kb",
        "header": {"alg": "ES256"},
        "payload": {"iss": "https://issuer.example", "cnf": {"jwk": {"kty": "EC"}}},
        "claims": {"email": "alice@example.com"},
        "disclosures": [{"salt": "s", "key": "email", "value": "alice@example.com"}],
        "kb_jwt_header": {"typ": "kb+jwt"},
        "kb_jwt_payload": {"aud": "wallet"},
    }


def test_wrap_and_signature_helpers() -> None:
    view = CredentialDetailsView()
    wrapped = view._wrap_panel_lines(["a" * 10, ""], width=4)

    assert len(wrapped) >= 3
    assert view._jwt_signature("a.b.c") == "c"
    assert view._jwt_signature("not-a-jwt") == ""


def test_clipboard_command_selection_and_execution(monkeypatch: pytest.MonkeyPatch) -> None:
    view = CredentialDetailsView()

    monkeypatch.setattr(details_mod.sys, "platform", "linux")
    monkeypatch.setattr(details_mod.os, "name", "posix", raising=False)
    monkeypatch.setenv("WAYLAND_DISPLAY", "way")
    monkeypatch.delenv("DISPLAY", raising=False)

    assert view._clipboard_commands() == [["wl-copy"]]

    monkeypatch.setattr(details_mod.shutil, "which", lambda cmd: "/usr/bin/" + cmd)
    monkeypatch.setattr(details_mod.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    ok, msg = view._run_copy_commands([["wl-copy"]], "content")
    assert ok and "wl-copy" in msg


def test_resolve_editor_and_open_panel_editor_success(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    view = CredentialDetailsView()
    panel = DetailPanel("Title", ["line 1"], column=0, weight=1)

    monkeypatch.delenv("VISUAL", raising=False)
    monkeypatch.setenv("EDITOR", "nano")
    assert view._resolve_editor() == "nano"

    monkeypatch.setattr(view, "_run_editor", lambda editor, path: SimpleNamespace(returncode=0))
    ok, msg = view._open_panel_in_editor(panel)
    assert ok
    assert "Opened panel" in msg

    path = view._write_temp_panel_file(panel)
    assert os.path.exists(path)
    view._cleanup_temp_file(path)
    assert not os.path.exists(path)


def test_disclosure_metadata_and_panels_structure() -> None:
    view = CredentialDetailsView()
    disclosure_lines = view._disclosure_lines(_decoded()["disclosures"])
    metadata_lines = view._metadata_lines(_credential())
    panels = view._build_panels(_credential(), _decoded())

    assert any("email" in line for line in disclosure_lines)
    assert any(line.startswith("id:") for line in metadata_lines)
    assert len(panels) >= 8
    assert panels[0].title == "Credential"


def test_layout_scroll_bounds_and_draw_panel() -> None:
    view = CredentialDetailsView()
    panel = DetailPanel("Panel", ["0123456789", "line2"], column=0, weight=1)
    stdscr = _FakeWin(max_y=30, max_x=120)

    for name in ("ACS_HLINE", "ACS_VLINE", "ACS_ULCORNER", "ACS_URCORNER", "ACS_LLCORNER", "ACS_LRCORNER"):
        if not hasattr(details_mod.curses, name):
            setattr(details_mod.curses, name, ord("#"))

    layout = view._layout_panels(30, 120, [panel])
    assert 0 in layout

    rendered, max_y, max_x = view._panel_scroll_bounds(panel, content_h=1, content_w=4, wrap_lines=False)
    assert rendered[0].startswith("0123") or rendered[0].startswith("012345")
    assert max_y >= 1
    assert max_x >= 1

    palette = {
        "border": 0,
        "active_border": 1,
        "title_by_col": [2, 3, 4, 5],
        "active_title": 6,
        "content": 0,
        "help": 7,
    }
    view._draw_panel(stdscr, panel, (0, 0, 10, 25), active=True, wrap_lines=False, palette=palette)
    assert any(call[0] == "addstr" for call in stdscr.calls)


def test_init_palette_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    view = CredentialDetailsView()

    monkeypatch.setattr(details_mod.curses, "has_colors", lambda: False)
    plain = view._init_palette()
    assert "border" in plain

    monkeypatch.setattr(details_mod.curses, "has_colors", lambda: True)
    monkeypatch.setattr(details_mod.curses, "start_color", lambda: None)
    monkeypatch.setattr(details_mod.curses, "use_default_colors", lambda: None)
    monkeypatch.setattr(details_mod.curses, "init_pair", lambda *_: None)
    monkeypatch.setattr(details_mod.curses, "color_pair", lambda value: value * 100)
    colorful = view._init_palette()
    assert colorful["active_border"] != plain["active_border"]


def test_handle_panel_key_scroll_copy_editor(monkeypatch: pytest.MonkeyPatch) -> None:
    view = CredentialDetailsView()
    panel = DetailPanel("Panel", ["a" * 40, "b" * 40], column=0, weight=1)
    stdscr = _FakeWin()

    monkeypatch.setattr(view, "_copy_to_clipboard", lambda text: (True, f"copied:{len(text)}"))
    monkeypatch.setattr(view, "_open_panel_in_editor", lambda p: (True, "opened"))
    monkeypatch.setattr(details_mod.curses, "def_prog_mode", lambda: None)
    monkeypatch.setattr(details_mod.curses, "endwin", lambda: None)
    monkeypatch.setattr(details_mod.curses, "reset_prog_mode", lambda: None)

    wrap, msg = view._handle_panel_key(stdscr, panel, (0, 0, 8, 12), ord("j"), True, "ready")
    assert wrap is True and panel.scroll_y >= 0

    wrap, msg = view._handle_panel_key(stdscr, panel, (0, 0, 8, 12), ord("w"), True, "ready")
    assert wrap is False and "Wrap" in msg

    wrap, msg = view._handle_panel_key(stdscr, panel, (0, 0, 8, 12), ord("c"), False, "ready")
    assert "copied" in msg

    wrap, msg = view._handle_panel_key(stdscr, panel, (0, 0, 8, 12), ord("e"), False, "ready")
    assert msg == "opened"


def test_run_iteration_and_show_paths(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    view = CredentialDetailsView()
    panel = DetailPanel("Panel", ["line"], column=0, weight=1)
    palette = {
        "border": 0,
        "active_border": 1,
        "title_by_col": [2, 3, 4, 5],
        "active_title": 6,
        "content": 0,
        "help": 7,
    }

    stdscr_small = _FakeWin(max_y=10, max_x=80, keys=[ord("q")])
    should_continue, active, wrap, status = view._run_iteration(
        stdscr_small, [panel], palette, active=0, wrap_lines=True, status_message="Ready"
    )
    assert not should_continue

    for name in ("ACS_HLINE", "ACS_VLINE", "ACS_ULCORNER", "ACS_URCORNER", "ACS_LLCORNER", "ACS_LRCORNER"):
        if not hasattr(details_mod.curses, name):
            setattr(details_mod.curses, name, ord("#"))

    stdscr = _FakeWin(max_y=40, max_x=160, keys=[9])
    should_continue, active, wrap, status = view._run_iteration(
        stdscr, [panel, panel], palette, active=0, wrap_lines=True, status_message="Ready"
    )
    assert should_continue and active == 1

    monkeypatch.setattr(details_mod.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(details_mod.sys.stdout, "isatty", lambda: False)
    view.show(_credential(), _decoded())
    out = capsys.readouterr().out
    assert "Credential" in out and "Claims" in out
