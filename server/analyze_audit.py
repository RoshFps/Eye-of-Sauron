#!/usr/bin/env python3
"""Look for DBSC session abuse in the audit log described in dbsc-proxy-audit-logging.md.

Reads JSON lines and reports sessions that match the server side signals from
docs/THREAT_MODEL.md:

  T1  one session used from two addresses inside a refresh window, or a refresh
      that failed its key proof just after the session was used from elsewhere
  T2  a refresh from a client that does not look like the browser that registered
  T3  the unbound cookie accepted for a session that had already registered

T4 needs the address of the login, which the audit record does not carry, so it
is not checked. Every finding is a lead to investigate, not proof of an attack:
these rules are hypotheses until they have been measured in the lab.

Uses only the standard library and never writes to the log.

  python3 server/analyze_audit.py server/sample-audit.jsonl
  python3 server/analyze_audit.py audit.jsonl --json --fail-on-findings
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

EVENTS = {"registered", "refreshed", "refresh_failed", "downgrade"}
CHROME = re.compile(r"\bChrome/\d+")
SEVERITY = {"high": 0, "medium": 1}


@dataclass
class Finding:
    threat: str
    severity: str
    session_id: str
    time: str
    reason: str


def printable(value: object, limit: int = 120) -> str:
    """Log fields such as User-Agent are attacker controlled: drop control characters, so they
    cannot move the cursor or fake lines in a terminal, and cap the length."""
    text = "".join(c if c.isprintable() else "?" for c in str(value))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def read_events(lines) -> tuple[list[dict], int]:
    """Return usable events in time order, and how many lines were not audit records."""
    events, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            when = datetime.fromisoformat(row["ts"].replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            when = when.astimezone(timezone.utc)
            if row["event_type"] not in EVENTS or not isinstance(row["session_id"], str) or not row["session_id"]:
                raise ValueError("not an audit event")
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            skipped += 1
            continue
        events.append({"when": when, "type": row["event_type"], "session": row["session_id"],
                       "ip": str(row.get("src_ip") or ""), "ua": str(row.get("user_agent") or ""),
                       "ja4": str(row.get("ja4") or "")})
    events.sort(key=lambda e: e["when"])
    return events, skipped


def analyze(events: list[dict], window: timedelta = timedelta(minutes=10)) -> list[Finding]:
    sessions = defaultdict(list)
    for event in events:
        sessions[event["session"]].append(event)

    findings = []
    for session, rows in sessions.items():
        seen = set()  # one finding per rule and session, so a noisy session stays readable

        def add(rule: str, threat: str, severity: str, event: dict, reason: str) -> None:
            if rule not in seen:
                seen.add(rule)
                findings.append(Finding(threat, severity, printable(session, 40),
                                        event["when"].strftime("%Y-%m-%d %H:%M:%S"), reason))

        registered = None
        last_from: dict[str, datetime] = {}  # address -> last time the session was used from it
        for event in rows:
            others = [ip for ip, at in last_from.items() if ip != event["ip"] and event["when"] - at <= window]
            if event["ip"] and others:
                if event["type"] == "refresh_failed":
                    add("T1-proof", "T1", "high", event,
                        f"key proof failed from {printable(event['ip'], 45)} just after use from {printable(others[-1], 45)}")
                else:
                    add("T1-address", "T1", "medium", event,
                        f"used from {printable(others[-1], 45)} and {printable(event['ip'], 45)} within the window")
            if event["type"] == "refreshed":
                if not CHROME.search(event["ua"]):
                    add("T2-agent", "T2", "high", event,
                        f"refreshed by a client that is not Chrome: {printable(event['ua'], 60) or 'no User-Agent'}")
                elif registered and registered["ja4"] and event["ja4"] and event["ja4"] != registered["ja4"]:
                    add("T2-ja4", "T2", "medium", event, "TLS fingerprint (JA4) changed since registration")
            if event["type"] == "downgrade" and registered:
                add("T3", "T3", "high", event, "unbound cookie accepted after the session was bound")
            if event["type"] == "registered":
                registered = registered or event
            if event["ip"]:
                last_from[event["ip"]] = event["when"]
    return sorted(findings, key=lambda f: (SEVERITY[f.severity], f.time, f.session_id))


def render(findings: list[Finding], events: list[dict], skipped: int) -> str:
    sessions = len({e["session"] for e in events})
    lines = [f"{len(events)} events, {sessions} sessions" + (f", {skipped} lines skipped" if skipped else "")]
    if findings:
        lines.append("")
        lines.append(f"{'SEVERITY':<9} {'THREAT':<7} {'TIME (UTC)':<20} {'SESSION':<14} REASON")
        lines += [f"{f.severity:<9} {f.threat:<7} {f.time:<20} {f.session_id:<14} {f.reason}" for f in findings]
        lines.append("")
        lines.append(f"{len(findings)} finding(s) to investigate. T4 is not checked: the log has no login address.")
    else:
        lines.append("No findings. T4 is not checked: the log has no login address.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Find DBSC session abuse in a dbsc-proxy audit log.")
    parser.add_argument("log", help="audit log in JSON lines format, or - for standard input")
    parser.add_argument("--window", type=float, default=10, metavar="MINUTES",
                        help="how close two uses must be to count as overlapping (default 10)")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument("--fail-on-findings", action="store_true", help="exit with status 1 if anything is found")
    args = parser.parse_args(argv)
    if not 0 < args.window <= 1440:
        parser.error("--window must be between 0 and 1440 minutes")
    try:
        if args.log == "-":
            events, skipped = read_events(sys.stdin)
        else:
            with open(args.log, encoding="utf-8", errors="replace") as fh:
                events, skipped = read_events(fh)
    except OSError as error:
        print(f"cannot read {args.log}: {error.strerror}", file=sys.stderr)
        return 2
    findings = analyze(events, timedelta(minutes=args.window))
    if args.json:
        print(json.dumps({"events": len(events), "skipped": skipped, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(render(findings, events, skipped))
    return 1 if findings and args.fail_on_findings else 0


if __name__ == "__main__":
    sys.exit(main())
