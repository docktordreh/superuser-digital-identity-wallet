from __future__ import annotations

import curses
import sys


class WalletMainMenuView:
    _TITLE = "Superuser Digital Identity Wallet"
    _OPTIONS: list[tuple[str, str]] = [
        ("1", "Receive credential from offer"),
        ("2", "List stored credentials"),
        ("3", "View credential details"),
        ("4", "Present credential for verification"),
        ("5", "Delete credential"),
        ("0", "Exit"),
    ]

    def _safe_addstr(self, win, y: int, x: int, text: str, attr: int = 0) -> None:
        try:
            win.addstr(y, x, text, attr)
        except curses.error:
            pass

    def _dialog_size(self, max_y: int, max_x: int) -> tuple[int, int]:
        content_width = max(len(f"{key}) {label}") for key, label in self._OPTIONS)
        content_width = max(content_width, len(self._TITLE), len("Select action"))
        width = min(max_x - 2, max(44, content_width + 6))
        height = min(max_y - 2, len(self._OPTIONS) + 7)
        return height, width

    def _draw_border(self, stdscr, top: int, left: int, height: int, width: int, attr: int) -> None:
        right = left + width - 1
        bottom = top + height - 1
        for x in range(left + 1, right):
            try:
                stdscr.addch(top, x, curses.ACS_HLINE, attr)
                stdscr.addch(bottom, x, curses.ACS_HLINE, attr)
            except curses.error:
                pass
        for y in range(top + 1, bottom):
            try:
                stdscr.addch(y, left, curses.ACS_VLINE, attr)
                stdscr.addch(y, right, curses.ACS_VLINE, attr)
            except curses.error:
                pass
        try:
            stdscr.addch(top, left, curses.ACS_ULCORNER, attr)
            stdscr.addch(top, right, curses.ACS_URCORNER, attr)
            stdscr.addch(bottom, left, curses.ACS_LLCORNER, attr)
            stdscr.addch(bottom, right, curses.ACS_LRCORNER, attr)
        except curses.error:
            pass

    def _draw(self, stdscr, selected: int) -> None:
        stdscr.erase()
        max_y, max_x = stdscr.getmaxyx()
        height, width = self._dialog_size(max_y, max_x)
        top = max(0, (max_y - height) // 2)
        left = max(0, (max_x - width) // 2)
        title_x = left + max(1, (width - len(self._TITLE)) // 2)

        self._draw_border(stdscr, top, left, height, width, curses.A_BOLD)
        self._safe_addstr(stdscr, top + 1, title_x, self._TITLE, curses.A_BOLD)
        self._safe_addstr(stdscr, top + 2, left + 1, "-" * max(0, width - 2))

        for index, (key, label) in enumerate(self._OPTIONS):
            y = top + 3 + index
            line = f"{key}) {label}"
            attr = curses.A_REVERSE if index == selected else curses.A_NORMAL
            self._safe_addstr(stdscr, y, left + 2, line[: max(0, width - 4)], attr)

        prompt = "Select action"
        self._safe_addstr(stdscr, top + height - 2, left + 2, prompt[: max(0, width - 4)], curses.A_DIM)
        stdscr.refresh()

    def _run(self, stdscr) -> str:
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.keypad(True)

        selected = 0
        while True:
            self._draw(stdscr, selected)
            key = stdscr.getch()

            if key in (ord("q"), 27):
                return "0"
            if key in (curses.KEY_UP, ord("k")):
                selected = (selected - 1) % len(self._OPTIONS)
                continue
            if key in (curses.KEY_DOWN, ord("j")):
                selected = (selected + 1) % len(self._OPTIONS)
                continue
            if key in (10, 13, curses.KEY_ENTER):
                return self._OPTIONS[selected][0]
            if ord("0") <= key <= ord("9"):
                pressed = chr(key)
                for option_key, _ in self._OPTIONS:
                    if option_key == pressed:
                        return option_key

    def select_action(self) -> str | None:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            return None
        try:
            return curses.wrapper(self._run)
        except curses.error:
            return None
