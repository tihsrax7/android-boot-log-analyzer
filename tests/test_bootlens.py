import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bootlens.analyzer import analyze, classify
from bootlens.parser import parse
from bootlens.report import render_html

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


class ParserTests(unittest.TestCase):
    def test_kernel_priority_uses_low_three_bits(self):
        record = parse("<11>[ 2.300] mmc0: I/O error", 7)
        self.assertEqual((record.severity, record.time, record.line), ("error", 2.3, 7))

    def test_logcat_layouts(self):
        cases = [
            ("12-16 09:00:01.123  11  12 W init: warning", "wall", "warning"),
            ("2.345  11  12 F AndroidRuntime: crash", "monotonic", "critical"),
            ("E/init(  123): failure", "", "error"),
        ]
        for text, clock, severity in cases:
            with self.subTest(text=text):
                record = parse(text, 1)
                self.assertEqual((record.clock, record.severity), (clock, severity))

    def test_invalid_date_preserves_message(self):
        record = parse("02-30 09:00:00.100 1 2 E init: failed", 1)
        self.assertIsNone(record.time)
        self.assertEqual(record.message, "failed")

    def test_permissive_denial(self):
        finding = classify(parse("I/auditd(1): avc: denied { read } permissive=1", 1))
        self.assertEqual(finding[:3], ("selinux-denial", "SELinux", "warning"))
        self.assertIn("did not block", finding[3])

    def test_benign_initialized_driver(self):
        self.assertIsNone(classify(parse("[ 0.200] demo: driver initialized successfully", 1)))

    def test_explicit_text_levels(self):
        for prefix, expected in [("ERROR", "error"), ("WARNING", "warning"), ("CRITICAL", "critical")]:
            with self.subTest(prefix=prefix):
                self.assertEqual(classify(parse(f"{prefix}: unexpected event", 1))[2], expected)


class IntegrationTests(unittest.TestCase):
    def analyze_text(self, body, **options):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "input.log"
            log.write_text(body, encoding="utf-8")
            return analyze([log], **options)

    def test_completed_demo(self):
        result = analyze([SAMPLES / "demo-dmesg.log", SAMPLES / "demo-logcat.log"])
        self.assertEqual(result["summary"]["by_category"], {"Kernel": 1, "Driver": 1, "SELinux": 1})
        logcat = result["sources"][1]
        self.assertEqual(logcat["boot_seconds"], 42)
        self.assertEqual(logcat["slow_operations"][0]["seconds"], 1.25)
        self.assertEqual([stage["slow"] for stage in logcat["stages"]], [False, True, True])

    def test_stalled_demo(self):
        result = analyze([SAMPLES / "stalled-dmesg.log"])
        self.assertEqual(result["issues"][0]["severity"], "critical")
        self.assertEqual(result["issues"][1]["occurrences"], 2)
        self.assertIsNone(result["sources"][0]["boot_seconds"])

    def test_literal_completion_overrides_screen_proxy(self):
        result = self.analyze_text("30.000 1 2 I boot_progress_enable_screen: 30000\n"
                                   "32.000 1 2 I init: sys.boot_completed=1\n")
        self.assertEqual(result["sources"][0]["boot_seconds"], 32)

    def test_screen_proxy_only_leaves_boot_duration_unknown(self):
        result = self.analyze_text("30.000 1 2 I boot_progress_enable_screen: 30000\n")
        source = result["sources"][0]
        self.assertEqual(source["completion"]["kind"], "screen-enable proxy")
        self.assertIsNone(source["boot_seconds"])

    def test_epoch_never_becomes_total_boot_time(self):
        result = self.analyze_text("1797480000.100 1 1 I init: sys.boot_completed=1\n", numeric_logcat="epoch")
        self.assertIsNone(result["sources"][0]["boot_seconds"])

    def test_mixed_clocks_not_subtracted(self):
        result = self.analyze_text("[ 1.000] init: init first stage started!\n"
                                   "12-16 09:00:01.100 1 1 I init: sys.boot_completed=1\n")
        source = result["sources"][0]
        self.assertEqual(source["stages"], [])
        self.assertEqual(source["clock_conflict_lines"], [2])

    def test_reversed_markers(self):
        result = self.analyze_text("30.000 1 2 I init: init first stage started!\n"
                                   "20.000 1 2 I init: sys.boot_completed=1\n")
        self.assertIsNone(result["sources"][0]["boot_seconds"])

    def test_grouping_keeps_only_first_five_evidence_lines(self):
        body = "".join(f"[ {n}.100] audit: audit({n}.0:1): avc: denied {{ read }}\n" for n in range(7))
        result = self.analyze_text(body)
        self.assertEqual((result["summary"]["issue_count"], result["summary"]["occurrences"]), (1, 7))
        self.assertEqual(len(result["issues"][0]["evidence"]), 5)

    def test_report_escapes_log_text(self):
        result = self.analyze_text("ERROR: <img src=x onerror=alert(1)>\n")
        html = render_html(result)
        self.assertIn("&lt;img", html)
        self.assertNotIn("<img", html)

    def test_empty_log(self):
        result = self.analyze_text("\n")
        self.assertEqual(result["summary"]["issue_count"], 0)
        self.assertIsNone(result["sources"][0]["completion"])

    def test_cli_writes_both_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            command = [sys.executable, "-m", "bootlens", str(SAMPLES / "demo-logcat.log"), "-o", directory]
            completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            output = Path(directory)
            report = json.loads((output / "boot_diagnostic.json").read_text(encoding="utf-8"))
            self.assertEqual(report["sources"][0]["boot_seconds"], 42)
            self.assertTrue((output / "boot_diagnostic.html").is_file())

    def test_cli_rejects_invalid_thresholds(self):
        completed = subprocess.run([sys.executable, "-m", "bootlens", "missing.log", "--slow-stage", "NaN"],
                                   cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(completed.returncode, 2)


if __name__ == "__main__":
    unittest.main()
