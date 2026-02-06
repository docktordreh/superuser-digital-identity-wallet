from __future__ import annotations

import curses
import sys
from typing import NamedTuple


class CredentialListRow(NamedTuple):
    index: int
    credential_id: str
    format_id: str
    received_at: str
    label: str
    claim_preview: str


class CredentialListView:
    def _safe_addstr(self, win, y: int, x: int, text: str, attr: int = 0) -> None:
        try:
            win.addstr(y, x, text, attr)
        except curses.error:
            pass

    def _draw_header(self, stdscr, width: int, title: str, selectable: bool) -> None:
        self._safe_addstr(stdscr, 0, 0, title[: max(0, width - 1)], curses.A_BOLD)
        header = "#   ID        Format           Received                    Label                      Claim keys"
        self._safe_addstr(stdscr, 1, 0, header[: max(0, width - 1)], curses.A_UNDERLINE)
        help_text = (
            "Up/Down/PgUp/PgDn/Home/End scroll | Enter select | q quit"
            if selectable
            else "Up/Down/PgUp/PgDn/Home/End scroll | q quit"
        )
        self._safe_addstr(stdscr, 2, 0, help_text[: max(0, width - 1)], curses.A_REVERSE)

    def _draw_rows(
        self,
        stdscr,
        rows: list[CredentialListRow],
        start: int,
        selected: int,
        height: int,
        width: int,
        selectable: bool,
    ) -> None:
        for visual_row in range(height):
            row_index = start + visual_row
            y = 3 + visual_row
            if row_index >= len(rows):
                self._safe_addstr(stdscr, y, 0, " " * max(0, width - 1))
                continue

            row = rows[row_index]
            line = (
                f"{row.index:<3} {row.credential_id[:8]:<10} {row.format_id[:14]:<16}"
                f"{row.received_at[:26]:<27} {row.label[:25]:<26} {row.claim_preview}"
            )
            attr = curses.A_REVERSE if selectable and row_index == selected else curses.A_NORMAL
            self._safe_addstr(stdscr, y, 0, line[: max(0, width - 1)], attr)

    def _clamp_window(self, selected: int, start: int, visible_rows: int, total: int) -> tuple[int, int]:
        if total <= 0:
            return 0, 0
        selected = max(0, min(selected, total - 1))
        max_start = max(0, total - visible_rows)
        start = max(0, min(start, max_start))
        if selected < start:
            start = selected
        elif selected >= start + visible_rows:
            start = selected - visible_rows + 1
        start = max(0, min(start, max_start))
        return selected, start

    def _run(self, stdscr, rows: list[CredentialListRow], title: str, selectable: bool) -> int | None:
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.keypad(True)

        selected = 0
        start = 0

        while True:
            stdscr.erase()
            height, width = stdscr.getmaxyx()
            visible_rows = max(1, height - 4)
            selected, start = self._clamp_window(selected, start, visible_rows, len(rows))

            self._draw_header(stdscr, width, title, selectable)
            self._draw_rows(stdscr, rows, start, selected, visible_rows, width, selectable)
            stdscr.refresh()

            key = stdscr.getch()
            if key in (ord("q"), 27):
                return None
            if selectable and key in (10, 13, curses.KEY_ENTER):
                if not rows:
                    return None
                return selected
            if key in (curses.KEY_UP, ord("k")):
                selected -= 1
            elif key in (curses.KEY_DOWN, ord("j")):
                selected += 1
            elif key == curses.KEY_PPAGE:
                selected -= visible_rows
            elif key == curses.KEY_NPAGE:
                selected += visible_rows
            elif key in (curses.KEY_HOME, ord("g")):
                selected = 0
            elif key in (curses.KEY_END, ord("G")):
                selected = len(rows) - 1

    def show(
        self,
        rows: list[CredentialListRow],
        *,
        title: str = "Stored credentials",
    ) -> None:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            return
        try:
            curses.wrapper(lambda stdscr: self._run(stdscr, rows, title, False))
        except curses.error:
            return

    def select(
        self,
        rows: list[CredentialListRow],
        *,
        title: str = "Select credential",
    ) -> int | None:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            return None
        try:
            return curses.wrapper(lambda stdscr: self._run(stdscr, rows, title, True))
        except curses.error:
            return None
