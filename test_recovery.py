"""Recovery after the capture worker exits without a final journal event."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing

import capture
from test_offline import PCAP_HEADER, dns_frame
import struct


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.session = Path(tmp.name)
        self.store = self.session / "store"
        self.log = self.session / "session.jsonl"
        self.start = dict(time="now", event="start", lock_version=1, rules=["dns-error"])
        self.log.write_text(json.dumps(self.start) + "\n", encoding="utf8")
        directory = self.session / "pending"
        directory.mkdir()
        self.pin = directory / "traffic_00001_20260101000000.pcapng"
        frame = dns_frame(True)
        self.pin.write_bytes(PCAP_HEADER + struct.pack("<4I", 1, 0, len(frame), len(frame)) + frame)

    def recover(self):
        return subprocess.run([sys.executable, capture.__file__, "recover", str(self.session),
                               "--store", str(self.store)], capture_output=True, timeout=30)

    def test_crash_releases_lock_and_orphan_is_indexed_once(self):
        script = ("import os, sys; from pathlib import Path; from capture import session_lock; "
                  "guard = session_lock(Path(sys.argv[1])); guard.__enter__(); os._exit(23)")
        child = subprocess.run([sys.executable, "-c", script, str(self.session)],
                               cwd=Path(capture.__file__).parent, timeout=10)
        self.assertEqual(child.returncode, 23)
        with self.log.open("ab") as stream:
            stream.write(b'{"event":"seg\xe4')
        for _ in range(2):
            result = self.recover()
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.pin.exists())
        with closing(sqlite3.connect(self.store / "index.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT frame,rule FROM hits").fetchall(), [(1,"dns-error")])
        self.assertEqual(self.log.read_bytes().count(b'"event": "recovered"'), 1)

    def test_concurrent_recovery_refused(self):
        original = self.log.read_bytes()
        with capture.session_lock(self.session):
            result = self.recover()
        self.assertIn(b"Cannot lock session", result.stderr)
        self.assertEqual(self.log.read_bytes(), original)
        self.assertTrue(self.pin.exists())
        self.assertFalse(self.store.exists())

    def test_invalid_journal_event_preserves_pending_file(self):
        with self.log.open("a", encoding="utf8") as stream:
            stream.write("null\n")
        result = self.recover()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Invalid session journal event", result.stderr)
        self.assertTrue(self.pin.exists())
        self.assertFalse(self.store.exists())

    def test_legacy_unfinished_refused(self):
        del self.start["lock_version"]
        self.log.write_text(json.dumps(self.start), encoding="utf8")
        self.assertIn(b"older capture", self.recover().stderr)
        self.assertTrue(self.pin.exists())

    def test_unreadable_segment_is_retained(self):
        self.pin.write_bytes(b"This is not a capture file.")
        self.assertNotEqual(self.recover().returncode, 0)
        self.assertTrue(self.pin.exists())
        self.assertNotIn(b'"event": "recovered"', self.log.read_bytes())
