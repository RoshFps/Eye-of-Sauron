# dbsc-proxy audit logging (milestone 2)

This is the plan for turning dbsc-proxy's request log into a security audit feed for
Wazuh. It is drafted ahead of milestone 2 and not yet applied to a running proxy.
`audit.go.example` in this folder holds the Go helper to adapt into the proxy.

## What exists today

dbsc-proxy already logs JSON through Go `slog`. Its main line is `"Handled request"`
with `status`, `method`, `path`, `dbscPubkey`, and `responseAction`. That is enough
to see traffic but not enough to detect the server side threats, which need the
session identity, who is calling, and what kind of DBSC event it is.

## The audit record

One JSON line per DBSC lifecycle event, with these fields:

| Field | Meaning |
|-------|---------|
| `event_type` | one of registered, refreshed, refresh_failed, downgrade |
| `session_id` | the DBSC session identifier |
| `key_thumbprint` | SHA-256 of the session public key, so the raw key is not logged |
| `src_ip` | the client address, from the first hop of X-Forwarded-For |
| `user_agent` | the client User-Agent |
| `ja4` | the client TLS fingerprint, supplied by the terminator (see below) |
| `ts` | event time in UTC |

## Event mapping

| Event | When the proxy emits it |
|-------|-------------------------|
| registered | a `POST /dbsc_proxy/StartSession` completes successfully |
| refreshed | a `POST /dbsc_proxy/Refresh` completes successfully |
| refresh_failed | a `POST /dbsc_proxy/Refresh` fails the key proof |
| downgrade | a request authenticates on the long lived unbound cookie while a bound session exists for it |

The downgrade case is the one new piece of logic. It needs a small change in the
main request path: when the proxy accepts the unbound cookie for a session that has
already registered DBSC, record a downgrade event. That is the T3 signal.

## The JA4 caveat

JA4 is a fingerprint of the TLS ClientHello. In this lab Caddy terminates TLS, so
the Go proxy only ever sees plain HTTP and cannot compute JA4 itself. JA4 must be
captured at the TLS layer and passed inward. Two options:

1. Capture it in Caddy with a JA4 fingerprint module and have Caddy set an `X-JA4`
   request header on the reverse proxy. The proxy then just logs that header. This
   is the approach `audit.go.example` assumes.
2. Have the proxy terminate TLS itself and compute JA4 from the ClientHello with a
   Go library. This drops Caddy from the path but changes the proxy's design.

Option 1 keeps the existing architecture. Until the Caddy side is in place, the
`ja4` field is simply empty, and the User-Agent still carries the main client tell
(the sharpbound proof of concept sends a fixed User-Agent and would stand out).

## How the threats map to this feed

- T1 replay: one `session_id` seen from two `src_ip` values inside a refresh window, or a `refresh_failed` with no valid proof shortly after activity elsewhere.
- T2 signing oracle: a `refreshed` event whose `ja4` or `user_agent` does not look like Chrome.
- T3 downgrade: a `downgrade` event for a session that has a `registered` event.
- T4 pre registration theft: a `registered` event whose `src_ip` differs from the login `src_ip`, or an implausible gap between them.

## Shipping to Wazuh

Write the audit lines to a file on the Linux defense VM, for example
`/var/log/dbsc-proxy/audit.jsonl`, and have the Wazuh manager read it:

```xml
<localfile>
  <location>/var/log/dbsc-proxy/audit.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

A custom decoder and the T1, T3, and T4 rules then act on these fields. They live in
`../wazuh/decoders` and `../wazuh/rules` and are written in milestone 2.
