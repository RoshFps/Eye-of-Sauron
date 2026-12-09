# wazuh/rules

Custom Wazuh detection rules for Eye of Sauron.

Rules are grouped by threat (see `docs/THREAT_MODEL.md`):

- Server side rules for T1, T3, T4 (milestone 2): failed refresh with no valid proof, one session from two sources, bound session presented on the unbound cookie, login and registration from different sources.
- Endpoint rules for T2 and T5 (milestone 4): non browser process touching the session store (event 4663), Platform Crypto Provider load by a non browser process (Sysmon 7), remote debugging flag on the browser (Sysmon 1), handle into the browser process (Sysmon 10).
- The correlation rule (milestone 5) that ties an endpoint signal and a server side refresh anomaly together for the same host.

Each rule should carry a comment linking it to its threat ID and to the false positive measurement that justified it.
