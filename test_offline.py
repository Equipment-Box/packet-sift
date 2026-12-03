"""Run CLI scans against small generated captures using the installed TShark."""
import hashlib
import ipaddress
import json
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing

import capture


PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def dns_frame(response):
    client = ipaddress.IPv6Address("2001:db8::1").packed
    server = ipaddress.IPv6Address("2001:db8::53").packed
    question = b"\x07example\x04test\x00" + struct.pack("!HH", 1, 1)
    dns = struct.pack("!6H", 1, 0x8183 if response else 0x0100, 1, 0, 0, 0) + question
    src, dst, sport, dport = (server, client, 53, 51000) if response else (client, server, 51000, 53)
    udp = struct.pack("!4H", sport, dport, 8 + len(dns), 0) + dns
    ipv6 = struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) + src + dst
    return bytes.fromhex("02000000000102000000000286dd") + ipv6 + udp


class OfflineScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            dumpcap = capture.find_dumpcap()
        except FileNotFoundError as error:
            raise unittest.SkipTest(str(error)) from error
        if not Path(shutil.which(dumpcap) or dumpcap).with_name("tshark.exe").is_file():
            raise unittest.SkipTest("Install Wireshark with TShark for offline integration tests")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Path(temp.name) / "store"
        self.sample = Path(temp.name) / "sample.pcap"
        with self.sample.open("wb") as output:
            output.write(PCAP_HEADER)
            for timestamp, response in enumerate((False, True), 1):
                frame = dns_frame(response)
                output.write(struct.pack("<IIII", timestamp, 0, len(frame), len(frame)) + frame)

    def scan(self, *rules, expect_success=True):
        command = [sys.executable, capture.__file__, "scan", str(self.sample),
                   "--store", str(self.store), *rules]
        result = subprocess.run(command, capture_output=True, timeout=30)
        self.assertEqual(result.returncode == 0, expect_success, result.stderr)

    def rows(self):
        with closing(sqlite3.connect(self.store / "index.sqlite3")) as db:
            return db.execute("SELECT frame, rule, digest FROM hits ORDER BY frame,rule").fetchall()

    def test_filters_frame_references_and_repeat_scan(self):
        rules = ("--domain", "EXAMPLE.TEST.", "--dns-errors", "--ip", "2001:db8::1")
        digest = hashlib.sha256(self.sample.read_bytes()).hexdigest()
        expected = [(1, "domain=example.test", digest), (1, "ip=2001:db8::1", digest),
                    (2, "dns-error", digest), (2, "ip=2001:db8::1", digest)]
        for _ in range(2):
            self.scan(*rules)
            self.assertEqual(self.rows(), expected)
        self.assertEqual([p.name for p in self.store.glob("*.capture")], [digest + ".capture"])
        self.assertEqual((self.store / (digest + ".capture")).read_bytes(), self.sample.read_bytes())

    def test_dumpcap_pipe_rotation_and_diagnostics(self):
        # Exercise the installed binaries without opening a real adapter.
        folder = self.sample.parent / "captures"
        frame = dns_frame(True)
        data = PCAP_HEADER + b"".join(
            struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame
            for i in range(80))
        cmd = [sys.executable, capture.__file__, "start", "-", "--buffer-mib", "16",
               "--segment-kb", "2", "--dns-errors", "--output", str(folder),
               "--store", str(self.store)]
        result = subprocess.run(cmd, input=data, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        log, = folder.glob("*/session.jsonl")
        rows = list(map(json.loads, log.read_bytes().splitlines()))
        self.assertEqual(rows[0]["requested_buffer_mib"], 16)
        segments = [row for row in rows if row["event"] == "segment"]
        self.assertGreater(len(segments), 1)
        self.assertEqual(sum(row["counts"]["dns-error"] for row in segments), 80)
        for row in segments:
            if row["close_observed_at"] is not None:
                self.assertEqual(row["file_bytes"], (log.parent / row["file"]).stat().st_size)
        self.assertTrue(any(row["close_observed_at"] for row in segments))
        quality, = [row for row in rows if row["event"] == "quality"]
        self.assertEqual(quality["dropped"], 0)
        if b"pcap:0" in result.stderr:
            self.assertEqual(quality["drop_sources"]["pcap"], 0)

    def test_no_match_and_empty_capture(self):
        self.scan("--domain", "other.test")
        self.sample.write_bytes(PCAP_HEADER)
        self.scan("--dns-errors")
        self.assertEqual(self.rows(), [])
        self.assertEqual(list(self.store.glob("*.capture")), [])

    def test_truncated_packet_preserves_prior_evidence(self):
        self.scan("--dns-errors")
        before = self.rows()
        self.sample.write_bytes(self.sample.read_bytes()[:-4])
        self.scan("--dns-errors", expect_success=False)
        self.assertEqual(self.rows(), before)
        self.assertEqual(len(list(self.store.glob("*.capture"))), 1)
