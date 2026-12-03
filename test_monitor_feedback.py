"""Exercise capture journal events through the desktop UI without an adapter."""
import runpy
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch


Monitor = runpy.run_path(str(Path(__file__).with_name("monitor.pyw")))["Monitor"]


class MonitorFeedbackTests(unittest.TestCase):
    def setUp(self):
        self.window = tk.Tk()
        self.window.withdraw()
        self.addCleanup(self.window.destroy)
        with patch.object(Monitor, "refresh"):
            self.app = Monitor(self.window)
        self.app.completed_segments = self.app.failed_segments = 0
        self.app.capture_exit_code = None

    def journal(self, event, **fields):
        self.app.events.put(("journal", dict(event=event, **fields)))
        self.app.poll()

    def segment(self, counts):
        self.journal("segment", counts=counts, file="test.pcapng", time="2026-01-01T10:00:00")

    def finish(self):
        self.app.events.put(("finished", (0, "")))
        self.app.poll()

    def test_zero_dns_errors_and_bilingual_hint(self):
        self.journal("start", rules=["dns-error"])
        self.assertIn("dns-error", self.app.summary.get())
        self.segment({"dns-error": 0})
        self.finish()
        self.assertIn("域名规则", self.app.summary.get())
        self.app.language_button.invoke()
        self.assertIn("No matches this session · dns-error", self.app.summary.get())
        self.assertIn("domain rule", self.app.summary.get())

    def test_each_rule_accumulates_across_segments(self):
        rule = "domain=example.com"
        self.journal("start", rules=[rule, "dns-error"])
        self.segment({rule: 1, "dns-error": 0})
        self.segment({rule: 2, "dns-error": 0})
        self.finish()
        self.assertIn(rule + ": 3", self.app.summary.get())
        self.assertIn("dns-error: 0", self.app.summary.get())
        self.assertNotIn("域名规则", self.app.summary.get())
