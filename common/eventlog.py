"""Buffered JSONL event log (spec §10.1, fairness rule 4).

``emit`` only appends a dict to an in-memory list. Serialization and disk I/O happen in
``flush``, which a background thread calls periodically and ``close`` calls at shutdown.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path


class EventLog:
    def __init__(self, path: Path, run_id: str, container: str, role: str,
                 flush_interval_s: float = 2.0) -> None:
        self.path = Path(path)
        self._base = {"run_id": run_id, "container": container, "role": role}
        self._interval = flush_interval_s
        self._buf: list[dict] = []
        self._buf_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def emit(self, event: str, **fields) -> None:
        rec = {"ts_ns": fields.pop("ts_ns", None) or time.time_ns(), **self._base, "event": event}
        rec.update(fields)
        with self._buf_lock:
            self._buf.append(rec)

    def flush(self) -> None:
        with self._write_lock:
            with self._buf_lock:
                batch, self._buf = self._buf, []
            if not batch:
                return
            data = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in batch)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(data)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="eventlog-flush", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            self.flush()

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        self.flush()
