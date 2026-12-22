"""Run with: python3 -m unittest discover -s server"""

import contextlib
import io
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

import analyze_audit as audit

CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/145.0.0.0 Safari/537.36"
SAMPLE = Path(__file__).with_name("sample-audit.jsonl")


def row(minute, kind, session="s1", ip="192.0.2.1", ua=CHROME, ja4="a"):
    return json.dumps({"event_type": kind, "session_id": session, "src_ip": ip, "user_agent": ua,
                       "ja4": ja4, "ts": f"2026-12-10T09:{minute:02d}:00Z"})


def threats(*rows, window=10):
    events, _ = audit.read_events(rows)
    return [(f.threat, f.severity) for f in audit.analyze(events, timedelta(minutes=window))]


class RuleTests(unittest.TestCase):
    def test_normal_session_is_quiet(self):
        self.assertEqual(threats(row(0, "registered"), row(8, "refreshed"), row(16, "refreshed")), [])

    def test_failed_proof_from_a_second_address_is_t1_high(self):
        self.assertEqual(threats(row(0, "registered"), row(3, "refresh_failed", ip="198.51.100.7")), [("T1", "high")])

    def test_failed_proof_from_the_same_address_is_not_reported(self):
        self.assertEqual(threats(row(0, "registered"), row(3, "refresh_failed")), [])

    def test_two_addresses_only_count_inside_the_window(self):
        moved = (row(0, "registered"), row(30, "refreshed", ip="198.51.100.7"))
        self.assertEqual(threats(*moved), [])
        self.assertEqual(threats(*moved, window=60), [("T1", "medium")])

    def test_client_that_is_not_chrome_is_t2(self):
        self.assertEqual(threats(row(0, "registered"), row(8, "refreshed", ua="tool/1.0")), [("T2", "high")])
        self.assertEqual(threats(row(0, "registered"), row(8, "refreshed", ua="")), [("T2", "high")])

    def test_changed_ja4_is_t2_but_a_missing_one_is_not(self):
        self.assertEqual(threats(row(0, "registered"), row(8, "refreshed", ja4="b")), [("T2", "medium")])
        self.assertEqual(threats(row(0, "registered"), row(8, "refreshed", ja4="")), [])

    def test_downgrade_needs_an_earlier_registration(self):
        self.assertEqual(threats(row(0, "registered"), row(8, "downgrade")), [("T3", "high")])
        self.assertEqual(threats(row(8, "downgrade")), [])

    def test_sessions_do_not_mix_and_order_does_not_matter(self):
        self.assertEqual(threats(row(8, "downgrade", session="s2"), row(0, "registered", session="s1")), [])
        self.assertEqual(threats(row(8, "downgrade"), row(0, "registered")), [("T3", "high")])

    def test_repeats_give_one_finding(self):
        rows = [row(0, "registered")] + [row(m, "downgrade") for m in range(1, 6)]
        self.assertEqual(threats(*rows), [("T3", "high")])


class InputTests(unittest.TestCase):
    def test_bad_lines_are_counted_not_fatal(self):
        bad = ["not json", "[]", "null", "{}", '{"ts": 5}', row(0, "unknown"), '{"ts":"x","event_type":"registered"}',
               '{"ts":"0001-01-01T00:00:00+14:00","event_type":"registered","session_id":"s"}']
        events, skipped = audit.read_events([*bad, "", row(0, "registered")])
        self.assertEqual((len(events), skipped), (1, len(bad)))

    def test_control_characters_cannot_reach_the_terminal(self):
        events, skipped = audit.read_events([row(0, "registered"), row(1, "refreshed", ua="\x1b[2Jevil\nhigh T9")])
        text = audit.render(audit.analyze(events), events, skipped)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\nhigh T9", text)

    def test_sample_shows_one_finding_per_scenario(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(audit.main([str(SAMPLE), "--json", "--fail-on-findings"]), 1)
        found = {(f["session_id"], f["threat"]) for f in json.loads(out.getvalue())["findings"]}
        self.assertEqual(found, {("sess-replay", "T1"), ("sess-oracle", "T2"), ("sess-downgrade", "T3")})

    def test_empty_and_missing_files(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl") as empty, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.main([empty.name, "--fail-on-findings"]), 0)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(audit.main(["/nonexistent/audit.jsonl"]), 2)


if __name__ == "__main__":
    unittest.main()
