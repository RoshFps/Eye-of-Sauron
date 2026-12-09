# Lab setup, milestone 1

Goal of milestone 1: a working lab where Chrome on a Windows virtual machine registers and refreshes a real DBSC bound session against a demo application behind dbsc-proxy, with host telemetry and server logs flowing into Wazuh. Getting DBSC itself to register and refresh is the hard part and the main objective of this milestone. Detection comes in later milestones.

Checked against the W3C DBSC Working Draft and Chrome documentation on 2026-12-09. Header names, flags, and store paths are current as of that date and should be re checked if anything below does not behave as described, because DBSC is still a draft and Chrome's behaviour has changed between releases.

## Topology

Two virtual machines on one host only network, plus the host for building images.

```
  +-------------------------------+        +------------------------------+
  | WIN-VICTIM (Windows 11)       |        | LNX-DEFENSE (Ubuntu/Debian)  |
  | Hyper-V gen 2 VM, vTPM on     |        | Wazuh manager + indexer      |
  | Chrome 145+                   |        | dbsc-proxy (Go)              |
  | Sysmon + Wazuh agent          |        | demo app (Django)            |
  | object access auditing        |        | Caddy for HTTPS              |
  +-------------------------------+        +------------------------------+
            |   host only network (for example 192.168.100.0/24)   |
            +-----------------------------------------------------+
```

Keep the network host only or internal so the lab cannot reach anything the author does not own, and so the attacker tooling in later milestones stays contained.

## WIN-VICTIM: Windows 11 with a virtual TPM

DBSC on Windows needs a TPM. Under Hyper-V that means a Generation 2 virtual machine with the virtual TPM enabled, which also requires the guardian and key protector that Hyper-V sets up for you when you tick the box.

1. Create a Generation 2 virtual machine for Windows 11. Give it at least 4 GB RAM and 2 vCPUs.
2. Enable the virtual TPM. In Hyper-V Manager this is Settings, Security, Enable Trusted Platform Module. Equivalent PowerShell on the host:

   ```powershell
   Enable-VMTPM -VMName "WIN-VICTIM"
   ```

   Confirm inside the guest after install by running `tpm.msc` or `Get-Tpm`; it should report a present, ready TPM.
3. Install Windows 11 and sign in with a local account for the lab. Do not use a personal Microsoft account.
4. Install Chrome and update it until `chrome://version` shows 145 or later. DBSC shipped for general use on Windows in Chrome 145 (February 2026). The `torry2/sharpbound` proof of concept used later in the project was exercised against Chrome 150, so a current Chrome is fine.
5. Enable DBSC for local testing. Chrome exposes `chrome://flags#device-bound-session-credentials` for this. If that flag is gone in your build because the feature has shipped, DBSC may already be on by default, or you may need to drive it through the origin trial path described below. Verify empirically in step "Confirm DBSC is working".

### Making the server trigger DBSC

DBSC only applies to HTTPS pages, and the browser only starts a session when the server sends the `Secure-Session-Registration` header on a response. In this lab the dbsc-proxy supplies that header, so the demo app itself needs no DBSC code. If you test against a public site instead, Chrome's current public path uses an origin trial token sent as an `Origin-Trial` header on the page that issues the registration header, usually the login page; the local flag above is the simpler route for a self hosted lab.

### Confirm DBSC is working

There is no settled DevTools panel for DBSC yet; Chrome's own documentation notes that debugging currently relies on histograms and network logs. Practical checks for this lab:

- In the proxy logs (see below), a `POST /dbsc_proxy/StartSession` should appear right after login, followed later by `POST /dbsc_proxy/Refresh` calls carrying a `Secure-Session-Response`.
- On the host, after a session has registered, the store file at `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Device Bound Sessions` should exist and grow. This file is also the object access auditing target below.
- `chrome://net-export` captures the network log if you need to inspect header exchange directly.

Record exactly what made DBSC register in `results/`, because this is the step most likely to need re checking against a newer Chrome.

## WIN-VICTIM: telemetry

### Sysmon

Install Sysmon with a configuration tuned for the signals in the threat model. For milestone 1 the aim is only to get Sysmon installed and shipping; the tuned configuration lives in `sysmon/` and is refined in later milestones. At minimum enable process creation with command line (event 1), image load (event 7) so the Platform Crypto Provider load can be studied later, and process access (event 10).

```powershell
# from an elevated prompt, with sysmon64.exe and the config present
sysmon64.exe -accepteula -i ..\sysmon\sysmon-dbsc.xml
```

### Object access auditing on the session store

The T2 signal depends on seeing a non browser process touch the DBSC store file. That needs Windows object access auditing turned on at the system level and a System Access Control List (SACL) placed on the file. The helper for this lives in `scripts/` and is developed in milestone 1; the shape of it is:

1. Enable the audit subcategory:

   ```powershell
   auditpol /set /subcategory:"File System" /success:enable /failure:enable
   ```

2. Place a SACL on the store file so that read and write access by anyone is audited. The file appears only after the first DBSC session registers, so this step runs after "Confirm DBSC is working". The target is:

   `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Device Bound Sessions`

   A SACL for audit can be set with `Set-Acl` on an audit rule, or with `icacls ... /audit`. The exact command is captured in the script once tested, because auditing a file Chrome keeps open needs checking for noise.

Access attempts then show up as event 4663 (an attempt to access an object) in the Security log, which the Wazuh agent forwards.

### Wazuh agent

Install the Wazuh agent and point it at LNX-DEFENSE. Configure it to forward Sysmon (channel `Microsoft-Windows-Sysmon/Operational`) and the Security log. The agent configuration snippet lives in `wazuh/` as the project develops.

## LNX-DEFENSE: Wazuh, proxy, and demo app

### Wazuh manager

Install the Wazuh manager and indexer, single node, using the official installation assistant. This is the collector and detection engine for both feeds. No custom decoders or rules are needed for milestone 1 beyond confirming that Sysmon events and the Security log arrive.

### Demo app and dbsc-proxy

The demo application is the Django notes app that ships with dbsc-proxy under `example-upstream/`, and `benweissmann/dbsc-proxy` sits in front of it. The proxy is a stateless Go service: it watches for the upstream's session cookie, adds the `Secure-Session-Registration` header, and handles registration and refresh, keeping its state in encrypted client cookies rather than any server store.

1. Install Go 1.25 or later and the `uv` Python tool.
2. Run the example upstream (listens on `localhost:8001`):

   ```bash
   cd example-upstream
   uv sync
   uv run python manage.py migrate
   uv run python manage.py runserver 127.0.0.1:8001
   ```

3. Run the proxy. It reads configuration from environment variables; there are no flags. The ones that matter for the lab:

   ```bash
   export DBSC_PROXY_UPSTREAM="http://127.0.0.1:8001"
   export DBSC_PROXY_SECRET="$(head -c 48 /dev/urandom | base64)"   # at least 32 bytes
   export DBSC_PROXY_LISTEN="127.0.0.1:8000"
   export DBSC_PROXY_COOKIE_NAME="session"
   export DBSC_PROXY_REFRESH_INTERVAL="15m"
   go run ./cmd/proxy
   ```

   A short refresh interval is useful in the lab because it forces frequent refreshes, which is exactly the traffic the detection work needs. Consider setting `DBSC_PROXY_REFRESH_INTERVAL` to something small such as `2m` while testing so refreshes are easy to observe, then noting the real world implication in the write up.

   The proxy registers these endpoints: `POST /dbsc_proxy/StartSession` for registration and `POST /dbsc_proxy/Refresh` for refresh. The project README in dbsc-proxy names the refresh path differently from the code; trust the code, which uses `/dbsc_proxy/Refresh`.

4. The proxy serves plain HTTP and is designed to sit behind a TLS terminator. DBSC requires HTTPS, so terminate TLS in front of it.

### HTTPS with Caddy

Put Caddy in front of the proxy to give the lab a trusted HTTPS origin. Caddy can run its own internal certificate authority, and you install that root into the Windows VM trust store so Chrome trusts the lab site without warnings. A minimal Caddyfile:

```
lab.local {
    tls internal
    reverse_proxy 127.0.0.1:8000
}
```

Then add `lab.local` to the Windows VM hosts file pointing at LNX-DEFENSE, and import Caddy's local root certificate into the Windows certificate store (Trusted Root Certification Authorities). mkcert is an equivalent route if you prefer to generate the certificate on the host and import both the certificate and its root. Either way the requirement is the same: Chrome on WIN-VICTIM must reach `https://lab.local` with no certificate warning, because DBSC will not engage on an untrusted or plain HTTP origin.

### The proxy already logs

dbsc-proxy logs JSON to stdout using Go's `slog`. Its main line is `"Handled request"` with fields including `status`, `method`, `path`, `dbscPubkey`, and `responseAction`. For milestone 1, capture this to a file so you can confirm registration and refresh are happening. In milestone 2 this logging is extended into the richer audit record the detection rules need (session identifier, key thumbprint, source address, User-Agent, JA4, and an event type), and shipped into Wazuh. For now, redirecting stdout to a file under the proxy directory is enough:

```bash
go run ./cmd/proxy 2>&1 | tee /var/log/dbsc-proxy.jsonl
```

## Definition of done for milestone 1

- WIN-VICTIM has a working vTPM confirmed by `Get-Tpm`.
- Chrome on WIN-VICTIM reaches `https://lab.local` with no certificate warning.
- Logging in to the demo app causes a `POST /dbsc_proxy/StartSession` in the proxy log, and continued use causes `POST /dbsc_proxy/Refresh` lines with a `Secure-Session-Response`.
- The store file `...\Network\Device Bound Sessions` exists on WIN-VICTIM and grows with session activity.
- Sysmon is installed on WIN-VICTIM and its events arrive at the Wazuh manager.
- Object access auditing is enabled and a SACL is placed on the store file, with event 4663 visible when the file is accessed.
- Exactly what was needed to make Chrome register DBSC is written down in `results/`, with the Chrome version.

Record anything that differed from this document, because it is the most likely part of the project to drift as Chrome and the spec move.
