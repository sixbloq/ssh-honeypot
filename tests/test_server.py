import tempfile
import time
import unittest
from pathlib import Path

import paramiko

from sshhoneypot.events import EventLogger
from sshhoneypot.server import Honeypot


class HoneypotIntegrationTests(unittest.TestCase):
    def test_captures_credentials_and_commands(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        logger = EventLogger(Path(tmp.name))
        honeypot = Honeypot(
            logger=logger,
            host_key=paramiko.RSAKey.generate(2048),
            bind_host="127.0.0.1",
            port=0,
            hostname="test-host",
        )
        port = honeypot.start()
        self.addCleanup(honeypot.stop)

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.addCleanup(client.close)
        client.connect(
            "127.0.0.1",
            port=port,
            username="root",
            password="hunter2",
            allow_agent=False,
            look_for_keys=False,
            timeout=5,
        )

        channel = client.invoke_shell()
        self.addCleanup(channel.close)
        channel.settimeout(5)
        channel.send("whoami\n")
        received = b""
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                chunk = channel.recv(4096)
            except Exception:
                break
            if not chunk:
                break
            received += chunk
            if b"root@test-host" in received:
                break
        self.assertIn(b"root", received)

        time.sleep(0.2)
        events = logger.read_events()
        auth = [event for event in events if event["event"] == "auth"]
        self.assertTrue(auth)
        self.assertEqual(auth[0]["username"], "root")
        self.assertEqual(auth[0]["password"], "hunter2")
        commands = [event for event in events if event["event"] == "command"]
        self.assertTrue(any(event["command"] == "whoami" for event in commands))


if __name__ == "__main__":
    unittest.main()
