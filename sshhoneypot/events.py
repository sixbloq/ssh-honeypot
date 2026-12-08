"""Thread-safe event logging to JSONL and a human-readable file."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class EventLogger:
    """Append events to ``events.jsonl`` and ``honeypot.log``."""

    def __init__(self, log_dir: Path):
        log_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir = log_dir
        self.jsonl_path = log_dir / "events.jsonl"
        self.text_path = log_dir / "honeypot.log"
        self._lock = threading.Lock()

    def log(self, event: str, **fields: Any) -> dict:
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
        }
        record.update(fields)
        line = json.dumps(record, ensure_ascii=False)
        text = self._format_text(record)
        with self._lock:
            with self.jsonl_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
            with self.text_path.open("a", encoding="utf-8") as handle:
                handle.write(text + "\n")
        return record

    @staticmethod
    def _format_text(record: dict) -> str:
        fields = {
            key: value
            for key, value in record.items()
            if key not in {"ts", "event"}
        }
        detail = "  ".join(f"{key}={value!r}" for key, value in fields.items())
        return f"{record['ts']}  {record['event']:<10} {detail}"

    def read_events(self) -> list[dict]:
        if not self.jsonl_path.exists():
            return []
        with self.jsonl_path.open(encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def read_text(self) -> str:
        if not self.text_path.exists():
            return ""
        return self.text_path.read_text(encoding="utf-8")
