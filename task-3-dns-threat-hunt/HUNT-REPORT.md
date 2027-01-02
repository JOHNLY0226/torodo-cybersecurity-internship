# Task 3: Threat Hunt in DNS Logs — Ghatpath Coach Lines

## Summary
Hunt of Nov 16–22, 2026 DNS logs (120,606 unique records) confirmed H2 DGA bursts and H3 DNS tunnelling. `HQ-LT-OPE05` aligns with the Nov 19 ISP notice, while `HQ-SRV-RPT01` exfiltrated data via `cloudsync-backup.example`. Block suspicious domains at both resolvers and isolate affected hosts.

## Hypotheses
- **H1 (Beaconing):** Reviewed after filtering `known_services.csv`; see `findings.csv`.
- **H2 (DGA):** Confirmed on `HQ-LT-OPE05` (Nov 19) and `HQ-LT-ACC07` (Nov 20–21).
- **H3 (DNS Tunnelling):** Confirmed on `HQ-SRV-RPT01` via `cloudsync-backup.example` (1,063 queries, mostly TXT).
- **H4 (Rare/New Domains):** Needs follow-up on single-host domains seen on `HQ-LT-ACC07`.

## Timeline (IST)
- : active during flagged window in Nov 16–22, 2026.
- `HQ-SRV-RPT01`: 2026-11-20 19:41:41 to 21:05:17 IST (`cloudsync-backup.example`)
- `HQ-LT-OPE05`: 2026-11-19 IST (DGA burst, matches ISP notice)
- `HQ-LT-ACC07`: 2026-11-18, 2026-11-20, 2026-11-21 IST (DGA bursts)



## Data Exfiltration
`HQ-SRV-RPT01` queried `cloudsync-backup.example` 1,063 times (1,062 TXT, max label length 56), indicating likely staged/encoded data transfer; inspect full decoded content offline per rules.

## Benign Look-Alikes
Excluded/labeled benign in `findings.csv`: `ghatpath.example`, `gcl.internal`, `fastcdn.example`, and `hoteltools.example`.

## Log Issues
Removed exact duplicates and recorded damaged lines (`dns-hq.jsonl.gz`: 3, `dns-depots.log.gz`: 1 after dedup) in IST.

## Recommendations
Apply `blocklist.txt` to both DNS resolvers, isolate `HQ-SRV-RPT01`, `HQ-LT-OPE05`, and `HQ-LT-ACC07`, check `BGM-CTR-02` for residual issues, and enable structured RCODE/TXT logging.
