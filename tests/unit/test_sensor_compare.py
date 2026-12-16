"""Unit tests for Milestone v0.1.0 sensor comparison utility."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "event-processing" / "collector" / "compare_sensors.py"
SPEC = importlib.util.spec_from_file_location("compare_sensors", MODULE_PATH)
assert SPEC and SPEC.loader
compare_sensors = importlib.util.module_from_spec(SPEC)
sys.modules["compare_sensors"] = compare_sensors
SPEC.loader.exec_module(compare_sensors)


class SensorCompareTests(unittest.TestCase):
    def test_compare_json_suricata_and_zeek_with_malformed_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eve = root / "eve.json"
            eve.write_text(
                "\n".join([
                    json.dumps({
                        "event_type": "alert",
                        "src_ip": "10.20.0.10",
                        "src_port": 44100,
                        "dest_ip": "10.30.0.20",
                        "dest_port": 80,
                        "proto": "TCP",
                        "alert": {"signature": "AI-NGFW LAB Test HTTP Probe"},
                    }),
                    "{malformed json",
                    json.dumps({
                        "event_type": "dns",
                        "src_ip": "10.20.0.10",
                        "src_port": 53531,
                        "dest_ip": "10.30.0.53",
                        "dest_port": 53,
                        "proto": "UDP",
                    }),
                ]),
                encoding="utf-8",
            )

            zeek_dir = root / "zeek"
            zeek_dir.mkdir()
            (zeek_dir / "conn.log").write_text(
                "\n".join([
                    json.dumps({
                        "id.orig_h": "10.20.0.10",
                        "id.orig_p": 44100,
                        "id.resp_h": "10.30.0.20",
                        "id.resp_p": 80,
                        "proto": "tcp",
                    }),
                    "not-json",
                ]),
                encoding="utf-8",
            )

            report = compare_sensors.build_report(eve, zeek_dir)
            self.assertEqual(report["suricata"]["total_records"], 2)
            self.assertEqual(report["suricata"]["malformed_lines"], 1)
            self.assertEqual(report["suricata"]["alerts"], ["AI-NGFW LAB Test HTTP Probe"])
            self.assertEqual(report["zeek"]["total_records"], 1)
            self.assertEqual(report["zeek"]["malformed_lines"], 1)
            self.assertEqual(report["comparison"]["shared_5tuples"], 1)
            self.assertEqual(report["comparison"]["suricata_only_5tuples"], 1)

    def test_zeek_tsv_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eve = root / "missing.json"
            zeek_dir = root / "zeek"
            zeek_dir.mkdir()
            (zeek_dir / "conn.log").write_text(
                "\n".join([
                    "#separator \\x09",
                    "#unset_field\t-",
                    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto",
                    "1765843200.0\tC123\t10.20.0.10\t53531\t10.30.0.53\t53\tudp",
                ]),
                encoding="utf-8",
            )

            report = compare_sensors.build_report(eve, zeek_dir)
            self.assertEqual(report["zeek"]["total_records"], 1)
            self.assertEqual(report["zeek"]["unique_flows"], 1)


if __name__ == "__main__":
    unittest.main()

