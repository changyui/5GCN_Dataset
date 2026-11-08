#!/usr/bin/env python3
"""
common.py — shared configuration, logging, and event sink for the attack clients.

Role:
  - Default Open5GS control-plane SBI endpoints and DB settings. Edit CONFIG below for a different setup.
  - emit()      : human-readable timeline log (sidecar-verdicts.jsonl plus console).
  - log_event() : one line per SBI request (events.jsonl).

Note: run this file and sbi_client.py in the same network namespace as Open5GS,
      so that the 127.0.0.x loopback SBI is reachable.
"""
from __future__ import annotations
import json
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent   # logs/, state/, data/ are created next to this file
LOG_DIR = ROOT / "logs"
EVIDENCE_DIR = LOG_DIR / "evidence"
STATE_DIR = ROOT / "state"
DATA_DIR = ROOT / "data"
for _d in (LOG_DIR, EVIDENCE_DIR, STATE_DIR, DATA_DIR):
    _d.mkdir(parents=True, exist_ok=True)

VERDICTS = LOG_DIR / "sidecar-verdicts.jsonl"   # human-readable timeline records
EVENTS = LOG_DIR / "events.jsonl"               # one event per SBI request

# ────────────────────────────────────────────────────────────────────────────
# CONFIG — Open5GS defaults. Edit here for a custom install.
# ────────────────────────────────────────────────────────────────────────────
SBI_SCHEME = "http"          # h2c by default; "https" for TLS (needs extra handling)
SBI_PORT = 7777              # default Open5GS SBI port; check with `netstat -tlnp | grep 7777`
NF_ADDR = {                  # standard loopback addresses
    "nrf":  ("127.0.0.10",  SBI_PORT),
    "scp":  ("127.0.0.200", SBI_PORT),
    "amf":  ("127.0.0.5",   SBI_PORT),
    "smf":  ("127.0.0.4",   SBI_PORT),
    "ausf": ("127.0.0.11",  SBI_PORT),
    "udm":  ("127.0.0.12",  SBI_PORT),
    "udr":  ("127.0.0.20",  SBI_PORT),
    "pcf":  ("127.0.0.13",  SBI_PORT),
    "nssf": ("127.0.0.14",  SBI_PORT),
    "bsf":  ("127.0.0.15",  SBI_PORT),
}
ALLOWLIST_ADDRS = {a for a, _ in NF_ADDR.values()}   # set of legitimate NF addresses

PLMN = [{"mcc": "999", "mnc": "70"}]     # default Open5GS test PLMN
IMSI_BASE = "999700000000001"            # first test-subscriber IMSI

# MongoDB (Open5GS default: local, no auth)
DB_URI = "mongodb://127.0.0.1:27017"
DB_NAME = "open5gs"
SUBSCRIBERS = "subscribers"

# ────────────────────────────────────────────────────────────────────────────
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def ts() -> str:
    return time.strftime("%H:%M:%S")


def emit(tag: str, msg: str, **fields):
    """Write one human-readable timeline line plus a JSONL record."""
    rec = {"ts": time.time(), "tag": tag, "msg": msg}
    rec.update(fields)
    with VERDICTS.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    extra = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"[{tag}] {msg}" + (f"  {extra}" if extra else ""))


def log_event(stream: str, nf: str, method: str, path: str,
              status, latency_ms: float, **extra):
    """One SBI request per line."""
    rec = {"ts": time.time(), "stream": stream, "nf": nf,
           "method": method, "path": path, "status": status,
           "latency_ms": round(latency_ms, 3)}
    rec.update(extra)
    with EVENTS.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")


def reset_events():
    """Clear the event sink before a collection run. Returns t0 (epoch seconds)."""
    EVENTS.write_text("", encoding="utf-8")
    return time.time()


# ── Core-log excerpt helpers. Not needed for data collection; kept harmless if unused. ──
def core_size(path) -> int:
    p = Path(path)
    return p.stat().st_size if p.exists() else 0


def core_capture(sid: str, label: str, path, pos: int, limit: int = 4000):
    p = Path(path)
    if not p.exists():
        return
    raw = p.read_bytes()[pos:pos + limit]
    text = _ANSI.sub("", raw.decode("utf-8", "replace")).rstrip()
    with (EVIDENCE_DIR / f"{sid}.log").open("a", encoding="utf-8") as f:
        f.write(f"\n----- [{ts()}] CORE LOG {label} -----\n{text}\n")


def evidence_reset(sid: str, desc: str):
    (EVIDENCE_DIR / f"{sid}.log").write_text(
        f"===== {sid} : {desc} =====\n", encoding="utf-8")


def evidence_mark(sid: str, text: str):
    with (EVIDENCE_DIR / f"{sid}.log").open("a", encoding="utf-8") as f:
        f.write(f"\n--- [{ts()}] {text} ---\n")
    print(f"  >> [{sid}] {text}")
