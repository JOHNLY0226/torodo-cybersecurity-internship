import csv
import gzip
import json
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(".")
IST = timezone(timedelta(hours=5, minutes=30))


def load_csv(rel):
    p = ROOT / rel
    if not p.exists():
        return []
    with p.open("r", encoding="utf-8", errors="replace", newline="") as f:
        return list(csv.DictReader(f))


def registered_domain(qname):
    q = (qname or "").strip(".").lower()
    parts = [x for x in q.split(".") if x]
    return ".".join(parts[-2:]) if len(parts) >= 2 else q


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def parse_ts_ist(val):
    if val is None:
        return None
    s = str(val).strip()
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            return dt.astimezone(IST).replace(tzinfo=None)
        return dt
    except Exception:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(s[:19], fmt)
            except Exception:
                pass
    return None


def iter_logs():
    damaged = Counter()
    seen_raw = set()
    rows = []
    for p in sorted((ROOT / "logs").glob("*")):
        if not (p.name.endswith(".gz") or p.suffix in {".log", ".jsonl", ".json", ".csv"}):
            continue
        opener = gzip.open if p.name.endswith(".gz") else open
        with opener(p, "rt", encoding="utf-8", errors="replace") as f:
            for _, line in enumerate(f, 1):
                raw = line.rstrip("\r\n")
                if not raw.strip():
                    continue
                if raw in seen_raw:
                    continue
                seen_raw.add(raw)

                rec = None
                try:
                    rec = json.loads(raw)
                except Exception:
                    m = re.search(
                        r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\S*\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)",
                        raw,
                    )
                    if m:
                        rec = {
                            "ts": m.group(1),
                            "src_ip": m.group(2),
                            "qname": m.group(3),
                            "qtype": m.group(4),
                            "rcode": m.group(5),
                        }

                if not isinstance(rec, dict):
                    damaged[p.name] += 1
                    continue

                ts_raw = (
                    rec.get("ts")
                    or rec.get("timestamp")
                    or rec.get("time")
                    or rec.get("@timestamp")
                )
                ts = parse_ts_ist(ts_raw)
                ip = str(
                    rec.get("client_ip")
                    or rec.get("src_ip")
                    or rec.get("ip")
                    or rec.get("client")
                    or ""
                ).strip()
                qname = str(
                    rec.get("qname")
                    or rec.get("query")
                    or rec.get("domain")
                    or rec.get("name")
                    or ""
                ).strip(".").lower()
                qtype = str(
                    rec.get("qtype") or rec.get("type") or rec.get("rrtype") or ""
                ).strip().upper()
                rcode = str(
                    rec.get("rcode")
                    or rec.get("status")
                    or rec.get("response")
                    or ""
                ).strip().upper()
                rows.append((ts, ip, qname, qtype, rcode, p.name))
    return rows, damaged


def main():
    known = set()
    for r in load_csv("network/known_services.csv"):
        for _, v in r.items():
            if v and "." in v:
                known.add(v.strip(".").lower())

    ip_to_host = {}
    for rel in ("network/assets.csv", "network/dhcp_leases.csv"):
        for r in load_csv(rel):
            host = (r.get("hostname") or r.get("host") or r.get("device") or "").strip()
            for _, v in r.items():
                if v and re.match(r"^\d+\.\d+\.\d+\.\d+$", v.strip()) and host:
                    ip_to_host[v.strip()] = host

    rows, damaged = iter_logs()
    print("Damaged after dedup:", dict(damaged), "| Unique rows:", len(rows))

    unknown = [r for r in rows if registered_domain(r[2]) not in known and r[2] not in known]
    print("Unknown rows:", len(unknown))

    # H1: Beaconing candidates
    by_host_dom = defaultdict(list)
    for ts, ip, qname, _, _, _ in unknown:
        if ts:
            by_host_dom[(ip, registered_domain(qname))].append(ts)

    h1 = []
    for (ip, dom), tlist in by_host_dom.items():
        if len(tlist) < 20:
            continue
        tlist.sort()
        gaps = [
            (tlist[i] - tlist[i - 1]).total_seconds()
            for i in range(1, len(tlist))
            if (tlist[i] - tlist[i - 1]).total_seconds() > 0
        ]
        if len(gaps) < 15:
            continue
        gaps.sort()
        med = gaps[len(gaps) // 2]
        hours = len({t.hour for t in tlist})
        near = sum(1 for g in gaps if abs(g - med) <= max(5.0, 0.15 * med)) / len(gaps)
        if hours >= 6 and near >= 0.5:
            h1.append(
                (
                    len(tlist),
                    round(med, 1),
                    round(near, 2),
                    ip_to_host.get(ip, ip),
                    dom,
                    str(tlist[0]),
                    str(tlist[-1]),
                )
            )

    print("\n--- H1 BEACONING TOP 15 ---")
    for x in sorted(h1, reverse=True)[:15]:
        print(x)

    # H2: NXDOMAIN bursts + resolving domain per day
    by_host_day = defaultdict(lambda: {"nx": [], "ok_doms": Counter()})
    for ts, ip, qname, _, rcode, _ in unknown:
        if not ts:
            continue
        day = ts.strftime("%Y-%m-%d")
        dom = registered_domain(qname)
        if "NXDOMAIN" in rcode:
            by_host_day[(ip, day)]["nx"].append(qname)
        elif "NOERROR" in rcode:
            by_host_day[(ip, day)]["ok_doms"][dom] += 1

    print("\n--- H2 DGA BURSTS TOP 15 ---")
    h2 = []
    for (ip, day), d in by_host_day.items():
        uniq_nx = len(set(d["nx"]))
        if uniq_nx >= 15:
            h2.append((uniq_nx, ip_to_host.get(ip, ip), day, d["ok_doms"].most_common(3)))
    for x in sorted(h2, reverse=True)[:15]:
        print(x)

    # H3: Tunneling (TXT / long labels / high entropy)
    h3_dom = defaultdict(
        lambda: {
            "count": 0,
            "txt": 0,
            "max_lbl_len": 0,
            "max_sub_len": 0,
            "subs": set(),
            "hosts": Counter(),
            "max_ent": 0.0,
        }
    )
    for _, ip, qname, qtype, _, _ in unknown:
        dom = registered_domain(qname)
        sub = qname[: -(len(dom) + 1)] if qname.endswith("." + dom) else ""
        first_lbl = qname.split(".")[0] if qname else ""
        ent = entropy(first_lbl)
        st = h3_dom[dom]
        st["count"] += 1
        if qtype == "TXT":
            st["txt"] += 1
        st["max_lbl_len"] = max(st["max_lbl_len"], len(first_lbl))
        st["max_sub_len"] = max(st["max_sub_len"], len(sub))
        st["max_ent"] = max(st["max_ent"], ent)
        if sub:
            st["subs"].add(sub)
        st["hosts"][ip_to_host.get(ip, ip)] += 1

    print("\n--- H3 TUNNELING TOP 15 ---")
    h3 = [
        (
            v["count"],
            v["txt"],
            len(v["subs"]),
            v["max_lbl_len"],
            v["max_sub_len"],
            round(v["max_ent"], 2),
            dom,
            v["hosts"].most_common(2),
        )
        for dom, v in h3_dom.items()
        if v["max_lbl_len"] >= 25 or v["max_sub_len"] >= 40 or v["txt"] >= 50
    ]
    for x in sorted(h3, reverse=True)[:15]:
        print(x)

    # H4: Single-host rare domains
    dom_hosts = defaultdict(Counter)
    for _, ip, qname, _, _, _ in unknown:
        dom_hosts[registered_domain(qname)][ip_to_host.get(ip, ip)] += 1

    h4 = [
        (cnt, host, dom)
        for dom, hc in dom_hosts.items()
        if len(hc) == 1 and not dom.endswith(".internal")
        for host, cnt in hc.items()
        if cnt >= 2
    ]
    print("\n--- H4 SINGLE-HOST DOMAINS TOP 20 ---")
    for x in sorted(h4, reverse=True)[:20]:
        print(x)


if __name__ == "__main__":
    main()
