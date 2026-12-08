import tempfile
import threading
import unittest
from pathlib import Path

from sshhoneypot.events import EventLogger


class EventLoggerTests(unittest.TestCase):
    def test_writes_jsonl_and_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            logger = EventLogger(Path(tmp))
            record = logger.log("auth", src_ip="203.0.113.5", username="root", password="x")
            self.assertEqual(record["event"], "auth")

            events = logger.read_events()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["src_ip"], "203.0.113.5")
            self.assertEqual(events[0]["username"], "root")

            text = logger.read_text()
            self.assertIn("auth", text)
            self.assertIn("root", text)

    def test_thread_safe_appends(self):
        with tempfile.TemporaryDirectory() as tmp:
            logger = EventLogger(Path(tmp))
            threads = [
                threading.Thread(target=logger.log, args=("command",), kwargs={"command": f"cmd{i}"})
                for i in range(20)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(len(logger.read_events()), 20)

    def test_creates_log_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "nested" / "logs"
            EventLogger(log_dir).log("connect", src_ip="127.0.0.1")
            self.assertTrue((log_dir / "events.jsonl").is_file())


if __name__ == "__main__":
    unittest.main()
