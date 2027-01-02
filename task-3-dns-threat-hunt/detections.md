# Daily DNS Detection Rules

## H1: Beaconing Detection
- **Logic:** Flag host+domain pairs with `>=25` queries across `>=6` hours and median gap `>=30s`.
- **Thresholds:** `min_queries=25`, `min_hours=6`, `median_gap_s>=30`.
- **Allow-list:** `network/known_services.csv`.
- **Alerts this week:** 153 | **False alarms:** review required.

## H2: DGA Burst Detection
- **Logic:** Flag host+day windows with `>=15` unique NXDOMAIN names followed by `NOERROR` resolution.
- **Thresholds:** `unique_nx>=15`.
- **Allow-list:** internal domains & `network/known_services.csv`.
- **Alerts this week:** 5 (3 malicious in `findings.csv`, 1 benign baseline `H-08`) | **False alarms:** 0 (verified).

## H3: DNS Tunnelling Detection
- **Logic:** Flag domains with high TXT share, long labels (`>=25` chars), and many unique subdomains.
- **Thresholds:** `max_label_len>=25` or `txt_count>=50`.
- **Allow-list:** `network/known_services.csv`.
- **Alerts this week:** 1 (`HQ-SRV-RPT01` / `cloudsync-backup.example`) | **False alarms:** 0.
