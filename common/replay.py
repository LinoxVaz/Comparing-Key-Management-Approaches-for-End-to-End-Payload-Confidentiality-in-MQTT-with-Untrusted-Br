"""Per-publisher sliding replay window (spec §7.1 step 2).

Tracks the highest seq seen (H) and which seqs in (H - size, H] were seen. A seq is accepted
once if it is newer than H or inside the window and unseen; duplicates and anything at or
below H - size are rejected. The caller checks the signature first, so forged messages never
move the window.
"""
from __future__ import annotations


class ReplayWindow:
    def __init__(self, size: int) -> None:
        if size < 1:
            raise ValueError("replay window size must be >= 1")
        self.size = size
        self._high: int | None = None
        self._seen: set[int] = set()

    def check_and_mark(self, seq: int) -> bool:
        if self._high is None:
            self._high = seq
            self._seen.add(seq)
            return True
        if seq > self._high:
            old_floor = self._high - self.size  # values <= floor are outside the window
            new_floor = seq - self.size
            if seq - self._high >= self.size:
                self._seen.clear()
            else:
                for s in range(old_floor + 1, new_floor + 1):
                    self._seen.discard(s)
            self._high = seq
            self._seen.add(seq)
            return True
        if seq <= self._high - self.size or seq in self._seen:
            return False
        self._seen.add(seq)
        return True


class ReplayGuard:
    def __init__(self, size: int) -> None:
        self.size = size
        self._windows: dict[str, ReplayWindow] = {}

    def check_and_mark(self, publisher_id: str, seq: int) -> bool:
        window = self._windows.get(publisher_id)
        if window is None:
            window = self._windows[publisher_id] = ReplayWindow(self.size)
        return window.check_and_mark(seq)
