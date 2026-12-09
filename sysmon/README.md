# sysmon

Sysmon configuration for the Eye of Sauron endpoint telemetry.

The tuned config `sysmon-dbsc.xml` is built up across milestones. It focuses on the events the threat model needs:

- Event 1 (process create) with command line, for the T5 remote debugging flag detection.
- Event 7 (image load), for studying which processes load the Platform Crypto Provider key storage DLL (candidate `pcpksp.dll`, to be confirmed) for T2.
- Event 10 (process access), for handles opened into the browser process for T5.

Keep the config minimal and documented so false positive work in later milestones is traceable.
