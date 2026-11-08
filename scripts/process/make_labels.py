#!/usr/bin/env python3
"""make_labels.py — assign per-invocation attack labels from records, capture, and attack window.

Usage:
  python make_labels.py <scenario> <records.json> <capture.pcap> <meta.txt> <out.csv>
  python make_labels.py --all <dataset_dir> [--check]
      Labels every attack run in <dataset_dir>/records. With --check, compares against
      <dataset_dir>/labels instead of writing.

Rules (only invocations issued by the attacker are positive):
  unknown_*      caller is 'unknown' and the request lies inside the attack window
  recombination  caller is the PCF and the event retrieves authentication data
  rate_anomaly   AMF request to the NF-instance resources of the NRF inside the attack window
  nf_deletion,
  ue_info_theft  request that is the only request on a TCP connection opened inside the
                 attack window (the attack client opens one connection per request,
                 legitimate NFs keep persistent connections, mostly opened at start-up)
The attack window [t0, t1] in meta.txt is stored in whole seconds, so it covers every request
from second t0 up to the end of second t1, i.e. t0 <= time < t1 + 1.
Requires tshark for the last two scenarios.
"""
import collections, csv, json, subprocess, sys
from pathlib import Path

SBI_PORT = 7777
SCENARIOS = ["unknown_registration", "unknown_paced", "unknown_burst", "recombination",
             "rate_anomaly", "nf_deletion", "ue_info_theft"]


def single_request_streams(pcap, t0, t1):
    cmd = ["tshark", "-r", str(pcap), "-d", f"tcp.port=={SBI_PORT},http2", "-Y", "http2.headers.method",
           "-T", "fields", "-e", "frame.time_epoch", "-e", "tcp.stream", "-E", "occurrence=f", "-E", "separator=|"]
    first, cnt = {}, collections.Counter()
    for ln in subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.splitlines():
        t, s = ln.split("|")
        first[s] = min(first.get(s, float("inf")), float(t)); cnt[s] += 1
    return {s for s in first if t0 <= first[s] < t1 + 1 and cnt[s] == 1}


def labels(scenario, records, pcap, meta):
    nodes = [n for t in json.load(open(records)) for n in t["nodes"]]
    t0, t1 = map(int, open(meta).read().split())
    inwin = lambda n: t0 * 1000 <= n["start_time"] < (t1 + 1) * 1000   # whole-second window
    if scenario.startswith("unknown_"):
        rule = lambda n: n["caller"].startswith("unknown") and inwin(n)
    elif scenario == "recombination":
        rule = lambda n: n["caller"] == "pcf" and "authentication" in n["operation_name"]
    elif scenario == "rate_anomaly":
        rule = lambda n: (inwin(n) and n["caller"] == "amf" and n["callee"] == "nrf"
                          and "nf-instances" in n["operation_name"])
    elif scenario in ("nf_deletion", "ue_info_theft"):
        atk = single_request_streams(pcap, t0, t1)
        rule = lambda n: n["call_id"].split("-")[0] in atk
    else:
        raise ValueError(f"unknown scenario {scenario}")
    return [(n["call_id"], n["start_time"], int(rule(n))) for n in nodes]


def write(rows, out):
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["call_id", "start_time", "label"]); w.writerows(rows)


def run_all(root, check):
    root, bad = Path(root), 0
    for rec in sorted((root / "records").glob("*.json")):
        name = rec.stem; scen = name.rsplit("_", 1)[0]
        if scen not in SCENARIOS:
            continue
        rows = labels(scen, rec, root / "pcap" / f"{name}.pcap", root / "meta" / f"{name}.txt")
        pos = sum(r[2] for r in rows)
        if check:
            ref = [(r["call_id"], int(r["start_time"]), int(r["label"]))
                   for r in csv.DictReader(open(root / "labels" / f"{name}.csv"))]
            ok = ref == rows; bad += not ok
            print(f"{name:<28} positives={pos:<6} {'OK' if ok else 'MISMATCH'}")
        else:
            (root / "labels").mkdir(exist_ok=True)
            write(rows, root / "labels" / f"{name}.csv")
            print(f"{name:<28} positives={pos}")
    return bad


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "--all":
        sys.exit(1 if run_all(a[1], "--check" in a) else 0)
    if len(a) != 5:
        sys.exit(__doc__)
    write(labels(*a[:4]), a[4])
