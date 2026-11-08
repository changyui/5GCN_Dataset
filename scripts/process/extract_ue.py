#!/usr/bin/env python3
"""extract_ue.py — recover the per-invocation UE ground truth from a capture.

Joins to the invocation records (records/*.json) by call_id (= tcp.stream-http2.streamid).
UE attribution order:
  1) SUPI (imsi-...) or SUCI in the request :path
  2) imsi-.../suci-... in the request body (JSON/multipart)
  3) resource-ID propagation: a resource ID in the Location header or path of an attributed
     request carries the UE to later calls that use that ID in their path
Calls that cannot be attributed (NF registration, discovery, status-notify, ...) get ue="".
Usage: python extract_ue.py <out_dir> <normal_Nue.pcap>...
Output: <out_dir>/<pcap name>.csv  (call_id, start_time, ue, source)
"""
import csv, re, subprocess, sys
from pathlib import Path

SBI_PORT = 7777
RE_SUPI = re.compile(r"imsi-(\d{5,15})", re.I)
RE_SUCI = re.compile(r"suci-[0-9a-z-]+", re.I)
RE_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
RE_ID = re.compile(r"/([0-9A-Za-z_-]{1,64})")
# path segments treated as UE resource IDs (service prefixes, versions, and fixed resource names excluded)
FIXED = {"v1", "v2", "nf-instances", "nf-status-notify", "subscriptions", "ue-authentications",
         "5g-aka-confirmation", "sm-contexts", "modify", "release", "pdu-sessions", "policies",
         "sm-policies", "delete", "pcfBindings", "ue-contexts", "n1-n2-messages", "registrations",
         "amf-3gpp-access", "authentication-data", "authentication-subscription",
         "authentication-status", "context-data", "provisioned-data", "am-data", "smf-select-data",
         "sm-data", "ue-context-in-smf-data", "smf-registrations", "subscription-data",
         "security-information", "generate-auth-data", "nf-discovery"}


def tshark_lines(pcap):
    fields = ["frame.time_epoch", "tcp.stream", "http2.streamid", "http2.type",
              "http2.headers.method", "http2.headers.path", "http2.headers.location", "http2.data.data"]
    cmd = ["tshark", "-r", str(pcap), "-d", f"tcp.port=={SBI_PORT},http2",
           "-Y", "http2.type==1 || http2.type==0", "-T", "fields",
           "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=|"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(out.stderr[:500])
    return out.stdout.splitlines()


def hexs_to_text(h):
    txt = []
    for part in h.split("|"):
        part = part.replace(":", "")
        try:
            txt.append(bytes.fromhex(part).decode("utf-8", "ignore"))
        except ValueError:
            pass
    return " ".join(txt)


def suci_to_supi(suci):
    # null-scheme (scheme 0) SUCI: suci-0-<MCC>-<MNC>-<routing>-0-<hnkey>-<MSIN> -> imsi-<MCC><MNC><MSIN>
    # Encrypted SUCI (scheme 1/2) cannot be converted. For testbed ground truth only.
    p = suci.split("-")
    if len(p) == 8 and p[1] == "0" and p[5] == "0":
        return "imsi-" + p[2] + p[3] + p[7]
    return suci


def ue_of_text(s):
    m = RE_SUPI.search(s or "")
    if m:
        return "imsi-" + m.group(1)
    m = RE_SUCI.search(s or "")
    return suci_to_supi(m.group(0).lower()) if m else ""


def path_ids(path):
    ids = set(RE_UUID.findall(path))
    for seg in path.strip("/").split("/")[1:]:
        if seg and seg not in FIXED and not seg.startswith("imsi-") and not seg.startswith("suci-"):
            ids.add(seg)
    return ids


def build(pcap):
    reqs, order, bodies, loc = {}, [], {}, {}
    for ln in tshark_lines(pcap):
        c = (ln.split("\t") + [""] * 8)[:8]
        te, stream, sid, typ, method, path, location, data = c
        sid = sid.split("|")[0]
        key = f"{stream.split('|')[0]}-{sid}"
        method = method.split("|")[0]
        if method:
            if key not in reqs:
                reqs[key] = dict(t=float(te.split("|")[0] or 0), path=path.split("|")[0])
                order.append(key)
        if data:
            bodies.setdefault(key, []).append(hexs_to_text(data))
        if location:
            loc[key] = location.split("|")[0]
    order.sort(key=lambda k: reqs[k]["t"])

    id2ue, rows = {}, []
    # pass 1: attribute from path and body, and register resource IDs
    first = {}
    for k in order:
        p = reqs[k]["path"]
        body = " ".join(bodies.get(k, []))
        ue, src = ue_of_text(p), "path"
        if not ue:
            ue, src = ue_of_text(body), "body"
        first[k] = (ue, src if ue else "")
        if ue:
            for i in path_ids(p) | path_ids(loc.get(k, "")):
                id2ue.setdefault(i, ue)
    # SUCI -> SUPI normalization: when both appear in one request, map the SUCI to the SUPI
    suci2supi = {}
    for k in order:
        body = " ".join(bodies.get(k, []))
        s, m = RE_SUCI.search(body), RE_SUPI.search(body + " " + reqs[k]["path"])
        if s and m:
            suci2supi[s.group(0).lower()] = "imsi-" + m.group(1)
    # pass 2: resource-ID propagation
    for k in order:
        ue, src = first[k]
        if not ue:
            for i in path_ids(reqs[k]["path"]):
                if i in id2ue:
                    ue, src = id2ue[i], "resource-id"
                    break
        ue = suci2supi.get(ue, ue)
        rows.append(dict(call_id=k, start_time=int(round(reqs[k]["t"] * 1000)), ue=ue, source=src))
    return rows


def main():
    OUT_DIR, pcaps = Path(sys.argv[1]), sys.argv[2:]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for p in pcaps:
        rows = build(p)
        name = Path(p).stem
        out = OUT_DIR / f"{name}.csv"
        with open(out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["call_id", "start_time", "ue", "source"])
            w.writeheader(); w.writerows(rows)
        n = len(rows); a = sum(1 for r in rows if r["ue"])
        from collections import Counter
        src = Counter(r["source"] for r in rows if r["ue"])
        ues = len({r["ue"] for r in rows if r["ue"]})
        print(f"[{name}] invocations={n} attributed={a} ({a/n*100:.1f}%) distinct_ue={ues} by={dict(src)}")


if __name__ == "__main__":
    main()
