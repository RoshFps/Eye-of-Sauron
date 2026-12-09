# results

Captured artifacts, baselines, and measurements from the lab.

What lands here across milestones:

- Milestone 1: exactly what was needed to make Chrome register DBSC, with the Chrome version and date.
- Milestone 3: every artifact the signing oracle technique (T2) leaves on the host and on the wire.
- Milestone 4: false positive measurements for the endpoint rules against normal browsing, including which legitimate processes load the Platform Crypto Provider.
- Milestone 5: the correlation demo.

Raw captures (event logs, packet captures, copied session stores) are kept out of git by `.gitignore`. Commit the distilled findings and summaries, not real session stores or raw dumps.
