# wazuh/agent

Wazuh agent configuration for the Windows victim VM.

`ossec.conf.snippet` holds the blocks to merge into the agent's `ossec.conf` so it
forwards the Sysmon operational channel and the filtered Security log to the Wazuh
manager on the defense VM. See the comments at the top of the snippet for the
merge location, the agent enrolment step, and how to restart the service.

This is endpoint configuration for milestone 1. The decoders and rules that act on
what the agent forwards live in `../decoders` and `../rules`.
