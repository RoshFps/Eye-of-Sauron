# scripts

Setup and helper scripts for the lab.

Planned for milestone 1:

- `enable-store-auditing.ps1`: turn on the Windows File System audit subcategory and place a SACL on the DBSC store file `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Device Bound Sessions` so that access by any process is audited (event 4663). The file exists only after the first DBSC session registers, so this runs after DBSC is confirmed working.

These scripts configure auditing on the author's own lab machine only. They do not touch any attacker tooling.
