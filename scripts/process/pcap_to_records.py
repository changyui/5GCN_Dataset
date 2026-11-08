#!/usr/bin/env python3
"""
pcap_to_records.py — convert an Open5GS SBI capture (pcap) into invocation-record JSON.

Pipeline:
  capture lo:7777 (h2c) with tcpdump/tshark, then convert with this script.
    - caller  = HTTP/2 User-Agent header (Open5GS sets the NF type; absent -> unknown)
    - callee  = service prefix of the :path (/n<nf>-... -> NF), even for SCP-indirect calls
    - operation_name = :path templated (UUID, amfId, SUPI, and other session IDs removed)
    - http_method = :method, status_code = response :status (matched by tcp.stream+streamid)
    - start_time  = request frame time (ms)
  Output: a list of trees, each invocation emitted as a one-node tree.

Usage:
  python pcap_to_records.py cap.pcap -o records.json
  python pcap_to_records.py cap.pcap -o out.json --attack-start <epoch> --attack-end <epoch> --split
  # --split: write two files, with requests inside the attack window going to *_attack.json

Note (HPACK): header compression is stateful, so the capture must start before each connection
      for the User-Agent to decode. On a connection captured mid-stream the caller may be empty.
Dependency: tshark (must be on PATH)
"""
from __future__ import annotations
import argparse, json, re, shutil, subprocess, sys
from pathlib import Path

SBI_PORT = 7777

# path service prefix -> NF (callee)
SVC2NF = {
    "nnrf": "nrf", "nudr": "udr", "nudm": "udm", "nausf": "ausf", "nsmf": "smf",
    "namf": "amf", "npcf": "pcf", "nnssf": "nssf", "nbsf": "bsf", "nsepp": "sepp",
    "nnwdaf": "nwdaf", "nudsf": "udsf", "nchf": "chf", "nnef": "nef",
}
KNOWN_NF = set(SVC2NF.values()) | {"scp", "nrf"}
HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH"}


def normalize_uri_template(uri: str) -> str:
    """Template the URI by removing session-specific IDs."""
    if not uri:
        return "/unknown"
    uri = str(uri).strip().split("?")[0]
    uri = re.sub(r"^https?://[^/]+", "", uri)
    uri = re.sub(r"urn:uuid:[0-9a-fA-F-]+", "urn:uuid:{uuid}", uri)
    uri = re.sub(r"/nf-instances/attack-[^/]+", "/nf-instances/{id}", uri)   # NF IDs named by the attack client
    uri = re.sub(r"/imsi-\d+", "/{supi}", uri, flags=re.I)
    uri = re.sub(r"/suci-[^/]+", "/{suci}", uri, flags=re.I)
    uri = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "/{id}", uri, flags=re.I)
    uri = re.sub(r"/[0-9a-fA-F]{8,}(?=/|$)", "/{id}", uri)
    uri = re.sub(r"\{supi\}-\d+", "{supi}-{id}", uri)
    uri = re.sub(r"/\d+", "/{num}", uri)
    uri = re.sub(r"//+", "/", uri)
    return uri if uri.startswith("/") else "/" + uri


def callee_from_path(path: str) -> str:
    seg = path.strip("/").split("/", 1)[0] if path else ""
    key = seg.split("-", 1)[0].lower()          # 'nudr-dr' -> 'nudr'
    return SVC2NF.get(key, "unknown")


def caller_from_ua(ua: str) -> str:
    # An empty UA is 'unobservable (unknown)', not a verdict of 'rogue'.
    #   - A real attacker (no UA) and an HPACK decode failure (legitimate) look the same on the wire.
    #   - Attack labels come from the injection window (ground truth), not from a caller heuristic.
    if not ua:
        return "unknown"
    u = ua.strip().lower()
    for nf in KNOWN_NF:
        if nf in u:
            return nf
    return "unknown:" + ua.strip()[:24]


def run_tshark(pcap: str):
    if not shutil.which("tshark"):
        sys.exit("tshark is required: sudo apt-get install -y tshark")
    fields = ["frame.time_epoch", "tcp.stream", "http2.streamid",
              "http2.headers.method", "http2.headers.path", "http2.headers.user_agent",
              "http2.headers.status", "http2.headers.authority"]
    cmd = ["tshark", "-r", pcap, "-d", f"tcp.port=={SBI_PORT},http2",
           "-Y", "http2.type==1", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"tshark failed:\n{out.stderr[:500]}")
    return out.stdout.splitlines()


def build_records(lines):
    # match request/response HEADERS by (tcp.stream, streamid)
    reqs, resps = {}, {}
    for ln in lines:
        c = ln.split("\t")
        c += [""] * (8 - len(c))
        te, stream, sid, method, path, ua, status, authority = c[:8]
        key = (stream, sid)
        if method:                              # request HEADERS
            reqs[key] = dict(t=float(te or 0), method=method.upper(),
                             path=path, ua=ua, authority=authority)
        elif status:                            # response HEADERS
            resps.setdefault(key, {})["status"] = status

    recs = []
    for key, r in reqs.items():
        m = r["method"] if r["method"] in HTTP_METHODS else "UNK"
        status = resps.get(key, {}).get("status", "")
        try:
            st = int(status)
        except ValueError:
            st = None
        callee = callee_from_path(r["path"])
        if callee == "unknown" and r["authority"]:      # fall back to authority if :path gives nothing (rare)
            pass
        recs.append({
            "call_id": f"{key[0]}-{key[1]}",
            "start_time": int(round(r["t"] * 1000)),      # ms
            "caller": caller_from_ua(r["ua"]),
            "callee": callee,
            "operation_name": normalize_uri_template(r["path"]),
            "http_method": m,
            "status_code": str(st) if st is not None else "",
            "is_error": 0 if (st is not None and st < 400) else 1,
        })
    recs.sort(key=lambda x: x["start_time"])
    return recs


def to_trees(recs):
    """Emit each invocation as a one-node tree ({nodes, edges, call_tree_start})."""
    return [{"nodes": [r], "edges": [[], []], "call_tree_start": r["start_time"]} for r in recs]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("-o", "--out", default="open5gs_records.json")
    ap.add_argument("--attack-start", type=float, default=None, help="attack window start, epoch (s)")
    ap.add_argument("--attack-end", type=float, default=None, help="attack window end, epoch (s)")
    ap.add_argument("--split", action="store_true", help="write normal/attack as two files")
    a = ap.parse_args()

    recs = build_records(run_tshark(a.pcap))
    if not recs:
        sys.exit("0 invocations extracted — check the capture, filter, and HPACK (capture from connection start).")

    import collections
    callers = collections.Counter(r["caller"] for r in recs)
    callees = collections.Counter(r["callee"] for r in recs)
    unresolved = sum(v for k, v in callers.items() if k == "unknown" or k.startswith("unknown"))
    print(f"[convert] {len(recs)} invocations")
    print(f"  caller (top): {callers.most_common(8)}")
    print(f"  callee (top): {callees.most_common(8)}")
    print(f"  unknown caller: {unresolved} ({unresolved/len(recs)*100:.1f}%) "
          f"— a high value means the capture did not start from the connection (HPACK), not an attack.")

    def mark(r):
        # attack label from the injection window (ground truth) only, never from an unknown caller.
        return (a.attack_start is not None and a.attack_end is not None and
                a.attack_start * 1000 <= r["start_time"] < a.attack_end * 1000)

    if a.split and (a.attack_start is None or a.attack_end is None):
        print("  WARNING: --split without --attack-start/--attack-end -> no attack labels (all normal).")
    if a.split:
        atk = [r for r in recs if mark(r)]
        nor = [r for r in recs if not mark(r)]
        Path(a.out.replace(".json", "_normal.json")).write_text(json.dumps(to_trees(nor), ensure_ascii=False))
        Path(a.out.replace(".json", "_attack.json")).write_text(json.dumps(to_trees(atk), ensure_ascii=False))
        print(f"[split] normal {len(nor)} / attack {len(atk)} -> *_normal.json, *_attack.json")
    else:
        Path(a.out).write_text(json.dumps(to_trees(recs), ensure_ascii=False))
        print(f"[save] {a.out}")


if __name__ == "__main__":
    main()
