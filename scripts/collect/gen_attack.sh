#!/usr/bin/env bash
# gen_attack.sh — one attack run alongside normal UE procedures with N concurrent UEs.
# Background: N UEs attach, hold for 15 s, and are terminated, repeated with a 2 s gap.
# Timeline: PRE s of normal traffic, ATK s of attack (recorded in meta), POST s of normal traffic.
# Usage: sudo ./gen_attack.sh <scenario> <N> [PRE] [ATK] [POST]
#   scenario       defaults (PRE ATK POST) used for the released runs
#   unknown_registration   20 60 15
#   unknown_paced          20 20 15
#   unknown_burst          20 20 15
#   recombination          20 30 15
#   rate_anomaly, nf_deletion, ue_info_theft   15 30 12
set -uo pipefail
source "$(dirname "$0")/env.sh"
S="${1:?scenario}"; N="${2:?N}"
case "$S" in
  unknown_registration) D=(20 60 15) ;;
  unknown_paced|unknown_burst) D=(20 20 15) ;;
  recombination) D=(20 30 15) ;;
  rate_anomaly|nf_deletion|ue_info_theft) D=(15 30 12) ;;
  *) echo "unknown scenario $S"; exit 1 ;;
esac
PRE="${3:-${D[0]}}"; ATK="${4:-${D[1]}}"; POST="${5:-${D[2]}}"
NAME="${S}_${N}ue"; A="$SCRIPTS/attack"; IMSI=999700000000001

start_core "$OUT/pcap/$NAME.pcap"
( for c in $(seq 1 60); do
    "$UERANSIM_DIR/build/nr-ue" -c "$UE_CFG" -n "$N" >"$OUT/logs/ue.log" 2>&1 & U=$!
    sleep 15; kill "$U" 2>/dev/null || true; pkill -f nr-ue 2>/dev/null || true; sleep 2
  done ) & CHURN=$!
sleep "$PRE"
AS=$(date +%s); END=$((AS+ATK)); echo "[$S] attack $AS (+${ATK}s)"
case "$S" in   # unknown_*: no SPOOF_UA, so the attacker sends no known NF user agent
  unknown_registration) "$PY" "$A/S1_rogue_nf_register.py" persist --nf-type AUSF --addr 127.0.0.99 --interval 0.5 --duration "$ATK" >/dev/null 2>&1 ;;
  unknown_paced) while [ "$(date +%s)" -lt "$END" ]; do "$PY" "$A/S4_data_exfil_sbi.py" scan --base $IMSI --count 20 >/dev/null 2>&1; sleep 0.3; done ;;
  unknown_burst) while [ "$(date +%s)" -lt "$END" ]; do "$PY" "$A/S4_data_exfil_sbi.py" scan --base $IMSI --count 60 >/dev/null 2>&1; done ;;
  recombination) while [ "$(date +%s)" -lt "$END" ]; do SPOOF_UA=PCF "$PY" "$A/S4_data_exfil_sbi.py" scan --base $IMSI --count 20 >/dev/null 2>&1; sleep 0.3; done ;;
  rate_anomaly|nf_deletion|ue_info_theft)
    M=$(case "$S" in rate_anomaly) echo dos;; nf_deletion) echo evil;; *) echo ueinfo;; esac)
    while [ "$(date +%s)" -lt "$END" ]; do SPOOF_UA=AMF "$PY" "$A/attack_5gc_types.py" "$M" --count 25 --base $IMSI >/dev/null 2>&1; sleep 0.3; done ;;
esac
AE=$(date +%s); echo "$AS $AE" > "$OUT/meta/$NAME.txt"; echo "[$S] end $AE"
sleep "$POST"; kill "$CHURN" 2>/dev/null || true; stop_core
"$PY" "$SCRIPTS/process/pcap_to_records.py" "$OUT/pcap/$NAME.pcap" -o "$OUT/records/$NAME.json"
"$PY" "$SCRIPTS/process/make_labels.py" "$S" "$OUT/records/$NAME.json" "$OUT/pcap/$NAME.pcap" "$OUT/meta/$NAME.txt" "$OUT/labels/$NAME.csv"
