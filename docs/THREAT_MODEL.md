# Threat model

Checked against the W3C DBSC Working Draft and Chrome documentation on 2026-12-09. Header names and store paths here are current as of that date. Treat every detection signal as a hypothesis until it is confirmed in the lab.

## What DBSC does

DBSC binds a web session to a key pair whose private key lives in the device TPM. The flow has two phases.

Registration. The server sends a `Secure-Session-Registration` response header on a login response, for example `Secure-Session-Registration: (ES256 RS256); path="/StartSession"`. Chrome generates a key pair in the TPM, then POSTs a signed JSON Web Token proving possession of the key to the registration endpoint. The server replies with a session configuration in JSON holding `session_identifier`, an optional `refresh_url`, a `scope`, and the `credentials` (the cookie names) that are bound to this session.

Refresh. The bound cookie is short lived. When a request carries an expired bound cookie, Chrome contacts the refresh endpoint before the original request proceeds. The server answers with `HTTP 403` and a `Secure-Session-Challenge`. Chrome signs the challenge with the TPM key and retries with a `Secure-Session-Response` header carrying the JWT, which has `typ` of `dbsc+jwt` and copies the challenge into the `jti` claim. On success the server issues a fresh bound cookie. The spec warns that a refresh can happen at any time, not only when the cookie has visibly expired.

The private key never leaves the TPM. That is the whole point: an attacker who copies cookies off a machine cannot reproduce the key proof from somewhere else.

## Attacker model

Assume the realistic cookie theft adversary. One of the following holds.

- The attacker has code running on the victim endpoint at normal user privilege, which is what infostealer malware achieves. No administrator rights are assumed, though some techniques would be easier with them.
- The attacker has exfiltrated a cookie and is operating from a different machine.

The victim has DBSC enabled and a working TPM. The question is not whether DBSC helps, it clearly does, but what an attacker can still do and what that activity looks like to a defender.

## Out of scope by design

The DBSC specification states plainly that a compromised device defeats it. In its own words DBSC "will not prevent temporary access to the browser session" while the attacker is resident on the device, and it relies on the session being "registered to an uncompromised device". So the local attacker is not a flaw in DBSC, it is a stated non goal. The contribution of this project is detection for exactly that stated non goal, where the specification offers no defence and leaves the problem to monitoring.

## Threats

### T1. Bound cookie replay from another host

The attacker steals the short lived bound cookie and the unbound cookie and replays them from a second machine.

What DBSC does. The bound cookie expires in minutes. The first request after expiry triggers a refresh, and the attacker cannot answer the challenge because the TPM key is on the victim machine. The replayed session dies at the first refresh.

Detection hypotheses, server side.
- A session whose refresh fails with no valid key proof shortly after the session was active elsewhere.
- One `session_identifier` seen from two distinct source addresses or two distinct client fingerprints inside a single refresh window.

Why this is the easy case. DBSC already breaks T1 on its own. It is in scope here mainly as the baseline that shows the control working, and because the brief failed refresh it produces is itself a useful signal.

### T2. TPM signing oracle on the victim host

This is the central threat. Malware on the victim host cannot extract the key, but it can ask the TPM to sign on its behalf.

The technique, as demonstrated by the `torry2/sharpbound` proof of concept, is:
1. Read Chrome's device bound session store, a SQLite file at `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Device Bound Sessions`, table `dbsc_session_tbl`. The store is read in place while Chrome may hold a lock on it.
2. Take the TPM wrapped key blob from that store and import it into the Platform Crypto Provider with `NCryptOpenStorageProvider("Microsoft Platform Crypto Provider")` and `NCryptImportKey` using an opaque key blob.
3. Sign DBSC challenges with `NCryptSignHash` (observed with the silent flag `0x40`) to mint the `Secure-Session-Response` JWT and keep the session alive from the attacker's own HTTP client.

Note what this does and does not require. It runs as the logged in user, with no administrator rights in the proof of concept, and it does not need to defeat DPAPI or app bound encryption for the key itself, because the wrapped key is handed straight to the TPM provider. That makes it quiet on the host. But it is not invisible.

Detection hypotheses, endpoint.
- A non browser process opening or reading the `Device Bound Sessions` store file. Windows object access auditing (event 4663) on that file, with Chrome and Edge as the expected accessors, is the first candidate.
- A non browser process loading the Platform Crypto Provider key storage DLL. The candidate is `pcpksp.dll`; this must be verified in the lab, and a baseline of which legitimate processes load it is needed before it can be a rule. Sysmon event 7 (image load) is the data source.
- Whether any ETW provider reliably records the TPM signing operation. The sharpbound author reported that `Microsoft-Windows-Crypto*` providers did not produce reliable events. This needs independent checking in the lab and may turn out to be a dead end.

Detection hypotheses, server side.
- The attacker's HTTP client is not Chrome. In the sharpbound proof of concept it even sends a fixed User-Agent string and disables TLS certificate validation. A refresh for a bound session arriving with a non Chrome client fingerprint (JA4 and User-Agent) is a strong tell. This is likely the most robust signal of the whole project because it does not depend on endpoint visibility.

### T3. Downgrade to the unbound cookie

Many deployments keep a longer lived unbound cookie alongside the bound one, so that sessions survive a TPM hiccup or an older client. If the application accepts the unbound cookie on some path, an attacker who holds it can sidestep the key proof entirely.

What DBSC does. This depends on how the site scopes the session and whether it refuses the unbound cookie once a session is bound. The specification gives servers the tools to be strict, but strictness is a deployment choice.

Detection hypotheses, server side.
- An active bound session that is suddenly presented on the unbound cookie alone.
- A session that was registered for DBSC being accepted without a bound cookie after registration.

### T4. Long lived cookie stolen before registration

There is a window between login and DBSC registration completing. A cookie stolen in that window lets the attacker register DBSC from their own host, so from that point on the attacker holds a legitimately bound session.

What DBSC does. Nothing, because the attacker registers the key as if they were the user. This is a race, and the defence is detecting the anomaly in where registration happened.

Detection hypotheses, server side.
- Login and DBSC registration originating from different network locations.
- A long gap, or an implausible one, between the login event and the registration event for the same account.

### T5. Live browser abuse

Rather than extract or drive the key, the attacker drives the real browser on the victim host. Everything the browser does, including the TPM signing, is legitimate, so the session and its key proofs look perfect.

Techniques include launching or relaunching Chrome with a remote debugging flag and then driving it over that port, or injecting into the running browser process.

Detection hypotheses, endpoint.
- A Chrome process created with a remote debugging command line flag, for example `--remote-debugging-port` or `--remote-debugging-pipe`. Sysmon event 1 (process create) with command line logging.
- A non browser process opening a handle into a browser process. Sysmon event 10 (process access), which is noisy and needs careful baselining.

## From signals to the correlation rule

Taken alone, most endpoint signals have false positives (security tools touch odd files, some software legitimately uses the TPM) and the server side signals cannot see the host. The intended headline deliverable is a Wazuh correlation rule that fires when an endpoint signal and a server side refresh anomaly appear for the same host inside a short window. For example: a non browser process touched the session store on host X, and within the same window the server saw a refresh for a session bound to host X arrive from a non Chrome client. Either signal alone is a maybe. Together they are a strong case, and that pairing is the research result worth writing up.

## Signal summary

| Threat | Endpoint signal | Server signal |
|--------|-----------------|---------------|
| T1 | none expected | failed refresh with no valid proof; one session from two sources in one window |
| T2 | 4663 on session store by non browser process; Sysmon 7 Platform Crypto Provider KSP load by non browser process | refresh with non Chrome client fingerprint (JA4 and User-Agent) |
| T3 | none expected | bound session presented on unbound cookie; session accepted without bound cookie after registration |
| T4 | none expected | login and registration from different sources; implausible login to registration timing |
| T5 | Sysmon 1 remote debugging flag on browser; Sysmon 10 handle into browser process | none expected, key use looks legitimate |

Every row is a starting hypothesis. The lab work is what turns the plausible ones into rules and discards the rest.
