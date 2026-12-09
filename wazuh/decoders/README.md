# wazuh/decoders

Custom Wazuh decoders for Eye of Sauron.

The main decoder here parses the JSON audit log emitted by dbsc-proxy (see `server/`) so that fields such as the session identifier, key thumbprint, source address, User-Agent, JA4 fingerprint, and event type become available to rules. Decoders are added in milestone 2 when server side logging is wired into Wazuh.
