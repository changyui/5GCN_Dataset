#!/usr/bin/env bash
# gen_normal.sh — normal traffic with N concurrent UEs.
# Each cycle: N UEs start together, register, establish a PDU session, hold it, and are terminated.
# Usage: sudo ./gen_normal.sh <N> [CYCLES=6] [HOLD=18] [GAP=3]
#   The released captures use 6 cycles (16 for N=5), an 18 s hold, and a 3 s gap.
set -uo pipefail
source "$(dirname "$0")/env.sh"
N="${1:?N}"; CYCLES="${2:-6}"; HOLD="${3:-18}"; GAP="${4:-3}"
NAME="normal_${N}ue"
start_core "$OUT/pcap/$NAME.pcap"
for c in $(seq 1 "$CYCLES"); do
  echo "[normal] cycle $c/$CYCLES (N=$N)"
  "$UERANSIM_DIR/build/nr-ue" -c "$UE_CFG" -n "$N" >"$OUT/logs/ue.log" 2>&1 & UPID=$!
  sleep "$HOLD"; kill "$UPID" 2>/dev/null || true; pkill -f nr-ue 2>/dev/null || true; sleep "$GAP"
done
stop_core
"$PY" "$SCRIPTS/process/pcap_to_records.py" "$OUT/pcap/$NAME.pcap" -o "$OUT/records/$NAME.json"
"$PY" "$SCRIPTS/process/extract_ue.py" "$OUT/ue_truth" "$OUT/pcap/$NAME.pcap"
