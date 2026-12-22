<p align="center">
  <img src="assets/logo.webp" alt="Eye of Sauron" width="320">
</p>

# Eye of Sauron

Detection engineering for abuse of Chrome Device Bound Session Credentials (DBSC).

The name is a working title: the project watches for session abuse that stays invisible to the browser's own binding, the way the tower watches for movement its armies cannot see.

DBSC binds a web session to a private key held in the device Trusted Platform Module (TPM). The browser proves possession of that key on a schedule, so a cookie copied to another machine stops working once the short lived bound cookie expires. Chrome shipped DBSC on Windows in Chrome 145 (February 2026) and the feature is still a W3C Working Draft.

The specification is explicit that a compromised device is out of scope. It states that DBSC "will not prevent temporary access to the browser session" while an attacker is resident on the machine. That gap is what this project studies. The goal is to detect, from the endpoint and from the server, the cases where an attacker still abuses a bound session despite DBSC being enabled.

This is a defensive research project. Any attacker tooling referenced here runs only inside isolated lab virtual machines that the author owns. Nothing in this repository is meant to be pointed at systems the author does not control. See the ethics note at the end.

## Threats in scope

The attacker model assumes the endpoint is already compromised at a normal user privilege level, or that a cookie has been exfiltrated, which matches the real cookie theft and infostealer activity that DBSC was built to raise the cost of. DBSC defeats the simplest of these outright, which is useful: the remaining techniques are narrower and noisier, and that is where detection has a chance.

| ID | Threat | What the attacker does | Does DBSC stop it | Where to look |
|----|--------|------------------------|-------------------|---------------|
| T1 | Bound cookie replay from another host | Steals the short lived bound cookie and replays it from a second machine | Yes, once the bound cookie expires (minutes) the replay fails at refresh | Server: refresh from a host whose key proof does not match, or a session used from two network locations inside one refresh window |
| T2 | TPM signing oracle on the victim host | Malware reads Chrome's session store, imports the TPM wrapped key through the Platform Crypto Provider, and signs refresh challenges itself to keep the session alive | No, this is the out of scope case; the key never leaves the TPM but a local process drives it | Endpoint: non browser process reading the session store and loading the Platform Crypto Provider KSP. Server: refresh traffic whose client fingerprint does not look like Chrome |
| T3 | Downgrade to the unbound cookie | Forces or waits for a path where the long lived unbound cookie is accepted instead of the bound one, sidestepping the key proof | Partly, depends on how the site scopes the session | Server: a session seen on the unbound cookie after DBSC registration, or a drop from bound to unbound for an active session |
| T4 | Long lived cookie stolen before registration | Grabs the login cookie in the window before DBSC registration completes, then registers DBSC from the attacker host | No, the attacker registers as if they were the user | Server: login and DBSC registration originating from different network locations, or registration far in time from login |
| T5 | Live browser abuse | Drives the real browser on the victim host through the remote debugging port or process injection, so all key use looks legitimate | No, the browser does the signing as designed | Endpoint: browser launched with a remote debugging flag, or a non browser process opening a handle into the browser process |

The threat model with full reasoning, assumptions, and the exact signals per threat is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Architecture

<p align="center">
  <img src="assets/architecture.jpg" alt="Windows 11 victim VM sends logs to a Linux defense VM running Wazuh. The victim reaches a demo app over HTTPS through dbsc-proxy, which ships a JSON audit log of registered, refreshed and downgrade events to the defense VM." width="640">
</p>

The endpoint produces host telemetry (Sysmon, object access auditing on the session store file). The server side is a demo application sitting behind `benweissmann/dbsc-proxy`, with JSON audit logging added to the proxy so every DBSC registration and refresh is recorded with its key thumbprint, source address, and client fingerprint. Both feeds land in Wazuh. The headline deliverable is a correlation rule that ties an endpoint signal and a server side refresh anomaly together for the same host.

## Try the log analyzer

`server/analyze_audit.py` reads the audit log described above and lists sessions that match the server side signals for T1, T2 and T3. It needs only Python 3.9 or newer, and the repository includes a small made-up log, so you can run it without the lab:

```bash
python3 server/analyze_audit.py server/sample-audit.jsonl
```

![Analyzer output for the sample log: one finding each for T1, T2 and T3](docs/analyzer.svg)

Useful options: `--window MINUTES` sets how close two uses must be to count as overlapping, `--json` prints findings for other tools, and `--fail-on-findings` sets the exit status for scripts. T4 is not checked yet, because the audit record does not carry the login address.

The sample is synthetic and the rules are still hypotheses. They have not been measured against real traffic, so treat a finding as a lead, not a verdict.

## Repository layout

| Path | Contents |
|------|----------|
| `docs/` | Threat model and lab setup guide |
| `sysmon/` | Sysmon configuration tuned for the signals above |
| `wazuh/decoders/`, `wazuh/rules/` | Wazuh decoders and detection rules |
| `sigma/` | Portable Sigma rules mirroring the Wazuh rules |
| `server/` | dbsc-proxy audit logging work, the log analyzer with its tests, and demo app notes |
| `scripts/` | Windows audit policy and setup helpers |
| `results/` | Captured artifacts, baselines, and false positive measurements |

## Milestones

1. Lab with DBSC working end to end: Windows VM with a TPM, Chrome registering and refreshing a real bound session against the demo app behind dbsc-proxy, telemetry flowing into Wazuh.
2. Server side logging into Wazuh, with detections for T1, T3, and T4.
3. Run the signing oracle technique (T2) in the lab and record every artifact it leaves on the host and on the wire.
4. Endpoint detection rules for T2 and T5, with false positive measurement against normal browsing.
5. The correlation rule that links an endpoint signal to a server side refresh anomaly, plus a demo.
6. Sigma rules, the write up, and lab cleanup.

Current milestone: 1.

## Status of the facts here

DBSC is a moving target. The specification is a Working Draft and Chrome's implementation has changed header names between origin trials. Header names, store paths, and flows in this repository were checked against the W3C draft and Chrome documentation on 2026-12-09 and are recorded with that date in the docs. Every detection idea in this project is a hypothesis until tested in the lab. That testing is the research.

## Ethics

This repository is for defensive detection research. The attacker techniques it references, including reading the session store and driving the TPM signing path, are run only inside virtual machines that the author owns and controls, against accounts and a demo application that the author set up for this purpose. Do not run them against any account, device, or service you are not authorised to test. The point of the work is to help defenders see this activity, not to make it easier to carry out.
