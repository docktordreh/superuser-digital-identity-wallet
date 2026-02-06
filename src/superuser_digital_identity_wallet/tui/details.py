from __future__ import annotations

import curses
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
from typing import Any

from superuser_digital_identity_wallet.models import DetailPanel, StoredCredential


class CredentialDetailsView:
    def _json_lines(self, value: Any) -> list[str]:
        return json.dumps(value, indent=2, ensure_ascii=False).splitlines()

    def _safe_addstr(self, win, y: int, x: int, value: str, attr: int = 0) -> None:
        try:
            win.addstr(y, x, value, attr)
        except curses.error:
            pass

    def _wrap_panel_lines(self, lines: list[str], width: int) -> list[str]:
        wrapped: list[str] = []
        safe_width = max(1, width)
        for line in lines:
            parts = textwrap.wrap(
                str(line),
                width=safe_width,
                break_long_words=True,
                break_on_hyphens=False,
                replace_whitespace=False,
                drop_whitespace=False,
            )
            wrapped.extend(parts or [""])
        return wrapped

    def _clipboard_commands(self) -> list[list[str]]:
        if sys.platform == "darwin":
            return [["pbcopy"]]
        if os.name == "nt":
            return [["clip"]]

        commands: list[list[str]] = []
        if os.environ.get("WAYLAND_DISPLAY"):
            commands.append(["wl-copy"])
        if os.environ.get("DISPLAY"):
            commands.extend(
                [
                    ["xclip", "-selection", "clipboard"],
                    ["xsel", "--clipboard", "--input"],
                ]
            )
        if commands:
            return commands

        return [
            ["wl-copy"],
            ["xclip", "-selection", "clipboard"],
            ["xsel", "--clipboard", "--input"],
        ]

    def _run_copy_commands(self, commands: list[list[str]], text: str) -> tuple[bool, str]:
        for cmd in commands:
            if shutil.which(cmd[0]) is None:
                continue
            try:
                subprocess.run(cmd, input=text, text=True, check=True)
                return True, f"Copied panel via {cmd[0]}"
            except Exception:
                continue
        return False, "Clipboard unavailable (check WAYLAND_DISPLAY/DISPLAY and wl-copy/xclip)"

    def _copy_to_clipboard(self, text: str) -> tuple[bool, str]:
        if not text:
            return False, "Nothing to copy"

        return self._run_copy_commands(self._clipboard_commands(), text)

    def _resolve_editor(self) -> str | None:
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
        if editor:
            return editor

        for candidate in ("nvim", "vim", "nano", "vi"):
            if shutil.which(candidate):
                return candidate
        return None

    def _write_temp_panel_file(self, panel: DetailPanel) -> str:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".txt",
            prefix="wallet-panel-",
            delete=False,
        ) as handle:
            handle.write(f"# {panel.title}\n\n")
            handle.write("\n".join(panel.lines))
            handle.write("\n")
            return handle.name

    def _run_editor(self, editor: str, tmp_path: str) -> subprocess.CompletedProcess:
        try:
            cmd = shlex.split(editor) + [tmp_path]
            return subprocess.run(cmd)
        except FileNotFoundError:
            shell_cmd = f"{editor} {shlex.quote(tmp_path)}"
            return subprocess.run(shell_cmd, shell=True)

    def _cleanup_temp_file(self, tmp_path: str | None) -> None:
        if not tmp_path or not os.path.exists(tmp_path):
            return
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    def _open_panel_in_editor(self, panel: DetailPanel) -> tuple[bool, str]:
        editor = self._resolve_editor()
        if not editor:
            return False, "No editor found (set $EDITOR or $VISUAL)"

        tmp_path = None
        try:
            tmp_path = self._write_temp_panel_file(panel)
            result = self._run_editor(editor, tmp_path)

            if result.returncode != 0:
                return False, f"Editor exit code {result.returncode}: {editor}"
            return True, f"Opened panel in {editor}"
        except Exception as exc:
            return False, f"Failed to open editor: {exc}"
        finally:
            self._cleanup_temp_file(tmp_path)

    def _jwt_signature(self, token: Any) -> str:
        if isinstance(token, str) and token.count(".") == 2:
            return token.split(".")[2]
        return ""

    def _disclosure_lines(self, disclosures: list[dict[str, Any]]) -> list[str]:
        disclosure_lines: list[str] = []
        for index, disclosure in enumerate(disclosures, start=1):
            disclosure_lines.append(f"{index}. salt: {disclosure.get('salt', '')}")
            if "key" in disclosure:
                disclosure_lines.append(f"   key: {disclosure.get('key')}")
            value = disclosure.get("value")
            disclosure_lines.append(f"   value: {json.dumps(value, ensure_ascii=False)}")
            disclosure_lines.append("")
        if disclosure_lines:
            return disclosure_lines
        return ["(none)"]

    def _metadata_lines(self, credential: StoredCredential) -> list[str]:
        return [
            f"id: {credential.id}",
            f"label: {credential.label}",
            f"format: {credential.format}",
            f"received: {credential.received_at}",
            f"offer_uri: {credential.offer_uri or '-'}",
        ]

    def _build_panels(self, credential: StoredCredential, decoded: dict[str, Any]) -> list[DetailPanel]:
        issuer_signature = self._jwt_signature(decoded.get("issuer_jwt", ""))
        kb_signature = self._jwt_signature(decoded.get("kb_jwt_raw"))

        cnf_jwk = decoded.get("payload", {}).get("cnf", {}).get("jwk")
        disclosure_lines = self._disclosure_lines(decoded.get("disclosures", []))
        metadata_lines = self._metadata_lines(credential)

        return [
            DetailPanel("Credential", metadata_lines, column=0, weight=1),
            DetailPanel("Encoded Credential", [decoded.get("raw", "")], column=0, weight=4),
            DetailPanel("Header", self._json_lines(decoded.get("header", {})), column=1, weight=2),
            DetailPanel("Payload", self._json_lines(decoded.get("payload", {})), column=1, weight=3),
            DetailPanel("Disclosure", disclosure_lines, column=1, weight=4),
            DetailPanel(
                "Signature Verify JWK",
                self._json_lines(cnf_jwk) if cnf_jwk else ["(not available)"],
                column=1,
                weight=2,
            ),
            DetailPanel(
                "Key Binding Header",
                self._json_lines(decoded.get("kb_jwt_header", {})),
                column=2,
                weight=2,
            ),
            DetailPanel(
                "Key Binding Payload",
                self._json_lines(decoded.get("kb_jwt_payload", {})),
                column=2,
                weight=3,
            ),
            DetailPanel(
                "Key Binding Signature",
                [kb_signature] if kb_signature else ["(none)"],
                column=2,
                weight=1,
            ),
            DetailPanel("Claims", self._json_lines(decoded.get("claims", {})), column=3, weight=5),
            DetailPanel(
                "Issuer Signature",
                [issuer_signature] if issuer_signature else ["(not available)"],
                column=3,
                weight=1,
            ),
        ]

    def _layout_panels(
        self,
        max_y: int,
        max_x: int,
        panels: list[DetailPanel],
    ) -> dict[int, tuple[int, int, int, int]]:
        usable_height = max(1, max_y - 1)
        col_count = 4
        gap = 1
        col_width = max(20, (max_x - gap * (col_count - 1)) // col_count)

        layout: dict[int, tuple[int, int, int, int]] = {}
        for col in range(col_count):
            indices = [idx for idx, panel in enumerate(panels) if panel.column == col]
            if not indices:
                continue

            x = col * (col_width + gap)
            heights = self._column_heights(usable_height, indices, panels)
            y = 0
            for idx, height in zip(indices, heights):
                layout[idx] = (y, x, height, col_width)
                y += height

        return layout

    def _column_heights(
        self,
        usable_height: int,
        indices: list[int],
        panels: list[DetailPanel],
    ) -> list[int]:
        total_weight = sum(max(1, panels[idx].weight) for idx in indices)
        heights: list[int] = []
        y = 0
        for pos, idx in enumerate(indices):
            remaining = len(indices) - pos - 1
            min_remaining = remaining * 4
            if pos == len(indices) - 1:
                height = usable_height - y
            else:
                proportional = usable_height * max(1, panels[idx].weight) // total_weight
                max_allowed = usable_height - y - min_remaining
                height = min(max(4, proportional), max_allowed)
            height = max(4, height)
            heights.append(height)
            y += height
        return heights

    def _draw_panel_border(
        self,
        stdscr,
        y: int,
        x: int,
        h: int,
        w: int,
        border_attr: int,
    ) -> None:
        for xx in range(x + 1, x + w - 1):
            try:
                stdscr.addch(y, xx, curses.ACS_HLINE, border_attr)
                stdscr.addch(y + h - 1, xx, curses.ACS_HLINE, border_attr)
            except curses.error:
                pass
        for yy in range(y + 1, y + h - 1):
            try:
                stdscr.addch(yy, x, curses.ACS_VLINE, border_attr)
                stdscr.addch(yy, x + w - 1, curses.ACS_VLINE, border_attr)
            except curses.error:
                pass
        try:
            stdscr.addch(y, x, curses.ACS_ULCORNER, border_attr)
            stdscr.addch(y, x + w - 1, curses.ACS_URCORNER, border_attr)
            stdscr.addch(y + h - 1, x, curses.ACS_LLCORNER, border_attr)
            stdscr.addch(y + h - 1, x + w - 1, curses.ACS_LRCORNER, border_attr)
        except curses.error:
            pass

    def _content_lines(self, panel: DetailPanel, content_w: int, wrap_lines: bool) -> list[str]:
        if wrap_lines:
            return self._wrap_panel_lines(panel.lines, content_w)
        return panel.lines

    def _panel_scroll_bounds(
        self,
        panel: DetailPanel,
        content_h: int,
        content_w: int,
        wrap_lines: bool,
    ) -> tuple[list[str], int, int]:
        rendered_lines = self._content_lines(panel, content_w, wrap_lines)
        max_scroll_y = max(0, len(rendered_lines) - content_h)
        max_line_len = max((len(line) for line in rendered_lines), default=0)
        max_scroll_x = 0 if wrap_lines else max(0, max_line_len - content_w)
        return rendered_lines, max_scroll_y, max_scroll_x

    def _draw_panel(
        self,
        stdscr,
        panel: DetailPanel,
        rect: tuple[int, int, int, int],
        active: bool,
        wrap_lines: bool,
        palette: dict[str, Any],
    ) -> None:
        y, x, h, w = rect
        if h < 4 or w < 8:
            return

        max_y, max_x = stdscr.getmaxyx()
        if y >= max_y or x >= max_x:
            return

        h = min(h, max_y - y - 1)
        w = min(w, max_x - x)
        if h < 4 or w < 8:
            return

        border_attr = palette["active_border"] if active else palette["border"]
        title_attr = (
            palette["active_title"]
            if active
            else palette["title_by_col"][panel.column % len(palette["title_by_col"])]
        )
        content_attr = palette["content"]

        self._draw_panel_border(stdscr, y, x, h, w, border_attr)

        self._safe_addstr(stdscr, y, x + 2, f" {panel.title} "[: max(0, w - 4)], title_attr)

        content_h = max(1, h - 2)
        content_w = max(1, w - 2)
        rendered_lines, max_scroll_y, max_scroll_x = self._panel_scroll_bounds(
            panel,
            content_h,
            content_w,
            wrap_lines,
        )
        panel.scroll_y = max(0, min(panel.scroll_y, max_scroll_y))
        panel.scroll_x = max(0, min(panel.scroll_x, max_scroll_x))
        if wrap_lines:
            panel.scroll_x = 0

        for row in range(content_h):
            line_index = panel.scroll_y + row
            line = rendered_lines[line_index] if line_index < len(rendered_lines) else ""
            segment = line[panel.scroll_x : panel.scroll_x + content_w]
            self._safe_addstr(stdscr, y + 1 + row, x + 1, segment.ljust(content_w), content_attr)

    def _init_palette(self) -> dict[str, Any]:
        palette: dict[str, Any] = {
            "border": curses.A_NORMAL,
            "active_border": curses.A_BOLD,
            "title_by_col": [curses.A_BOLD, curses.A_BOLD, curses.A_BOLD, curses.A_BOLD],
            "active_title": curses.A_BOLD,
            "content": curses.A_NORMAL,
            "help": curses.A_REVERSE,
        }
        if not curses.has_colors():
            return palette

        try:
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_YELLOW, -1)
            curses.init_pair(3, curses.COLOR_GREEN, -1)
            curses.init_pair(4, curses.COLOR_MAGENTA, -1)
            curses.init_pair(5, curses.COLOR_BLUE, -1)
            curses.init_pair(6, curses.COLOR_WHITE, -1)
            return {
                "border": curses.color_pair(1),
                "active_border": curses.color_pair(2) | curses.A_BOLD,
                "title_by_col": [
                    curses.color_pair(3) | curses.A_BOLD,
                    curses.color_pair(4) | curses.A_BOLD,
                    curses.color_pair(5) | curses.A_BOLD,
                    curses.color_pair(6) | curses.A_BOLD,
                ],
                "active_title": curses.color_pair(2) | curses.A_BOLD,
                "content": curses.A_NORMAL,
                "help": curses.color_pair(1) | curses.A_REVERSE,
            }
        except curses.error:
            return palette

    def _handle_small_terminal(self, stdscr) -> bool:
        self._safe_addstr(stdscr, 0, 0, "Terminal too small for details TUI")
        self._safe_addstr(stdscr, 1, 0, "Resize terminal or press q to exit")
        stdscr.refresh()
        key = stdscr.getch()
        return key in (ord("q"), 27)

    def _draw_all_panels(
        self,
        stdscr,
        panels: list[DetailPanel],
        layout: dict[int, tuple[int, int, int, int]],
        active: int,
        wrap_lines: bool,
        palette: dict[str, Any],
    ) -> None:
        for idx, panel in enumerate(panels):
            rect = layout.get(idx)
            if rect is None:
                continue
            self._draw_panel(
                stdscr,
                panel,
                rect,
                active=(idx == active),
                wrap_lines=wrap_lines,
                palette=palette,
            )

    def _draw_footer(
        self,
        stdscr,
        max_y: int,
        max_x: int,
        wrap_lines: bool,
        status_message: str,
        palette: dict[str, Any],
    ) -> None:
        mode_text = "wrap:on" if wrap_lines else "wrap:off"
        help_text = (
            "Tab/Left/Right: focus | Up/Down/PgUp/PgDn: scroll | "
            "w: wrap | c: copy panel | e: open in $EDITOR | h/l: horiz scroll | q: quit"
        )
        footer = f"[{mode_text}] {help_text} | {status_message}"
        self._safe_addstr(stdscr, max_y - 1, 0, footer[: max_x - 1], palette["help"])

    def _next_active_panel(self, key: int, active: int, panel_count: int) -> int | None:
        if key in (9, curses.KEY_RIGHT):
            return (active + 1) % panel_count
        if key in (curses.KEY_BTAB, curses.KEY_LEFT):
            return (active - 1) % panel_count
        return None

    def _handle_panel_key(
        self,
        stdscr,
        panel: DetailPanel,
        rect: tuple[int, int, int, int],
        key: int,
        wrap_lines: bool,
        status_message: str,
    ) -> tuple[bool, str]:
        content_h = max(1, rect[2] - 2)
        content_w = max(1, rect[3] - 2)
        _, max_scroll_y, max_scroll_x = self._panel_scroll_bounds(panel, content_h, content_w, wrap_lines)

        if key in (curses.KEY_UP, ord("k")):
            panel.scroll_y = max(0, panel.scroll_y - 1)
            return wrap_lines, status_message
        if key in (curses.KEY_DOWN, ord("j")):
            panel.scroll_y = min(max_scroll_y, panel.scroll_y + 1)
            return wrap_lines, status_message
        if key == curses.KEY_PPAGE:
            panel.scroll_y = max(0, panel.scroll_y - content_h)
            return wrap_lines, status_message
        if key == curses.KEY_NPAGE:
            panel.scroll_y = min(max_scroll_y, panel.scroll_y + content_h)
            return wrap_lines, status_message
        if key == ord("g"):
            panel.scroll_y = 0
            return wrap_lines, status_message
        if key == ord("G"):
            panel.scroll_y = max_scroll_y
            return wrap_lines, status_message
        if key == ord("w"):
            panel.scroll_x = 0
            next_wrap = not wrap_lines
            return next_wrap, f"Wrap {'enabled' if next_wrap else 'disabled'}"
        if key == ord("h") and not wrap_lines:
            panel.scroll_x = max(0, panel.scroll_x - 6)
            return wrap_lines, status_message
        if key == ord("l") and not wrap_lines:
            panel.scroll_x = min(max_scroll_x, panel.scroll_x + 6)
            return wrap_lines, status_message
        if key in (ord("0"), curses.KEY_HOME) and not wrap_lines:
            panel.scroll_x = 0
            return wrap_lines, status_message
        if key == curses.KEY_END and not wrap_lines:
            panel.scroll_x = max_scroll_x
            return wrap_lines, status_message
        if key == ord("c"):
            _, status_message = self._copy_to_clipboard("\n".join(panel.lines))
            return wrap_lines, status_message
        if key == ord("e"):
            curses.def_prog_mode()
            curses.endwin()
            _, status_message = self._open_panel_in_editor(panel)
            curses.reset_prog_mode()
            stdscr.refresh()
            return wrap_lines, status_message

        return wrap_lines, status_message

    def _run_iteration(
        self,
        stdscr,
        panels: list[DetailPanel],
        palette: dict[str, Any],
        active: int,
        wrap_lines: bool,
        status_message: str,
    ) -> tuple[bool, int, bool, str]:
        stdscr.erase()
        max_y, max_x = stdscr.getmaxyx()
        if max_y < 16 or max_x < 100:
            should_continue = not self._handle_small_terminal(stdscr)
            return should_continue, active, wrap_lines, status_message

        layout = self._layout_panels(max_y, max_x, panels)
        self._draw_all_panels(stdscr, panels, layout, active, wrap_lines, palette)
        self._draw_footer(stdscr, max_y, max_x, wrap_lines, status_message, palette)
        stdscr.refresh()

        key = stdscr.getch()
        if key in (ord("q"), 27):
            return False, active, wrap_lines, status_message

        next_active = self._next_active_panel(key, active, len(panels))
        if next_active is not None:
            return True, next_active, wrap_lines, status_message

        rect = layout.get(active)
        if rect is None:
            return True, active, wrap_lines, status_message

        panel = panels[active]
        wrap_lines, status_message = self._handle_panel_key(
            stdscr,
            panel,
            rect,
            key,
            wrap_lines,
            status_message,
        )
        return True, active, wrap_lines, status_message

    def _run(self, stdscr, panels: list[DetailPanel]) -> None:
        curses.use_default_colors()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.keypad(True)

        palette = self._init_palette()

        active = 0
        wrap_lines = True
        status_message = "Ready"
        while True:
            should_continue, active, wrap_lines, status_message = self._run_iteration(
                stdscr,
                panels,
                palette,
                active,
                wrap_lines,
                status_message,
            )
            if not should_continue:
                return

    def _print_plain(self, credential: StoredCredential, decoded: dict[str, Any]) -> None:
        print("Credential")
        print(f"id: {credential.id}")
        print(f"label: {credential.label}")
        print(f"format: {credential.format}")
        print(f"received: {credential.received_at}")
        print(f"offer_uri: {credential.offer_uri or '-'}")
        print("\nHeader")
        print(json.dumps(decoded.get("header", {}), indent=2, ensure_ascii=False))
        print("\nClaims")
        print(json.dumps(decoded.get("claims", {}), indent=2, ensure_ascii=False))
        print("\nPayload")
        print(json.dumps(decoded.get("payload", {}), indent=2, ensure_ascii=False))

    def show(self, credential: StoredCredential, decoded: dict[str, Any]) -> None:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            self._print_plain(credential, decoded)
            return

        panels = self._build_panels(credential, decoded)
        try:
            curses.wrapper(lambda stdscr: self._run(stdscr, panels))
        except curses.error:
            self._print_plain(credential, decoded)
