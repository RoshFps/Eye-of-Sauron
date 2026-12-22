# server

Server side work: the demo application behind `benweissmann/dbsc-proxy`, and the audit logging added to the proxy.

The demo app is the Django notes app that ships with dbsc-proxy under `example-upstream/`. The proxy is a stateless Go service that adds the `Secure-Session-Registration` header, handles registration at `POST /dbsc_proxy/StartSession` and refresh at `POST /dbsc_proxy/Refresh`, and keeps state in encrypted client cookies.

The proxy already logs JSON via Go `slog` (its main line is `"Handled request"` with `status`, `method`, `path`, `dbscPubkey`, `responseAction`). The milestone 2 work here extends that into a richer audit record for detection:

- session identifier
- key thumbprint
- source address
- User-Agent
- JA4 client fingerprint
- event type: registered, refreshed, refresh_failed, downgrade

That record is what ships into Wazuh. A non Chrome JA4 on a refresh is the main server side signal for T2.

Notes on how the proxy is patched, and the exact fields, go here as the work is done. The proxy itself is cloned separately and not vendored into this repository unless a patch set is kept as a diff.

`analyze_audit.py` checks that record for T1, T2 and T3 offline, before the Wazuh rules exist. `sample-audit.jsonl` is a made-up log to try it on. Run the tests with `python3 -m unittest discover -s server`.

`Caddyfile` in this folder is the TLS front for the proxy on the defense VM. It terminates HTTPS for `lab.local` with Caddy's internal certificate authority and reverse proxies to dbsc-proxy, because DBSC only engages on a trusted HTTPS origin. Its own comments cover installing the Caddy root into the Windows trust store and the hosts entry.
