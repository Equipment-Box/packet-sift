"""Offline regression for the live ring-to-index handoff. No adapter required."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import capture


PRODUCER = """
from pathlib import Path
import time
for n in range(90):
    path = Path(f'traffic_{n:05d}_20260101000000.pcapng')
    path.write_bytes(str(n).encode())
    print(path.name, flush=True)
    if n >= 59:
        Path(f'traffic_{n-59:05d}_20260101000000.pcapng').unlink()
    time.sleep(0.006)

"""


class RingTests(unittest.TestCase):
    def run_capture(self, session, index, limit=capture.PENDING_LIMIT):
        with patch.object(capture.evidence, "index_segment", index), patch.object(
                capture, "PENDING_LIMIT", limit), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = capture.monitor([sys.executable, "-c", PRODUCER], session,
                {"dns-error": "unused"}, None, session, False, capture.Journal(session), 4)
        rows = [json.loads(line) for line in (session / "session.jsonl").read_text("utf8").splitlines()]
        return status, rows

    def test_rotation_during_backlog(self):
        seen = []
        with tempfile.TemporaryDirectory() as directory:
            session = Path(directory)
            def index(path, *args):
                deadline = time.monotonic() + 10
                while not seen and not (session / "pending" / "traffic_00089_20260101000000.pcapng").exists():
                    if time.monotonic() > deadline:
                        raise TimeoutError("Final closed segment did not reach the index queue")
                    time.sleep(0.02)
                seen.append(int(path.read_bytes()))
                return {"dns-error": 0}
            status, rows = self.run_capture(session, index)
            self.assertEqual(status, 0)
            self.assertEqual(seen, list(range(90)))
            self.assertGreater(rows[-1]["peak_waiting_segments"], 60)
            self.assertFalse((session / "pending").exists())

    def test_quota_stops_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            status, rows = self.run_capture(Path(directory), lambda *args: {}, limit=0)
            self.assertNotEqual(status, 0)
            self.assertTrue(any(r["event"] == "segment_error" for r in rows))
            self.assertTrue(any("limit" in r.get("reason", "") for r in rows))


if __name__ == "__main__":
    unittest.main()
