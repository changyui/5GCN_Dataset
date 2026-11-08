# env.sh — shared settings for the collection scripts. Override any value with an environment variable.
SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UERANSIM_DIR="${UERANSIM_DIR:-$HOME/UERANSIM}"            # patched UERANSIM build (see ../patches)
GNB_CFG="${GNB_CFG:-$UERANSIM_DIR/config/open5gs-gnb.yaml}"
UE_CFG="${UE_CFG:-$UERANSIM_DIR/config/open5gs-ue.yaml}"
OUT="${OUT:-$SCRIPTS/../out}"                              # output dataset root
PY="${PY:-python3}"                                        # needs the h2 package (attack clients)
SBI_IF="${SBI_IF:-lo}"; SBI_PORT="${SBI_PORT:-7777}"
mkdir -p "$OUT"/{pcap,records,meta,labels,ue_truth,logs}

# Start capture first, then restart every NF so that each SBI connection, and thus the HPACK
# state needed to decode headers such as User-Agent, is captured from its first frame.
start_core() {   # $1 = pcap path
  pkill -f nr-ue 2>/dev/null || true; pkill -f nr-gnb 2>/dev/null || true; sleep 1
  tcpdump -i "$SBI_IF" "tcp port $SBI_PORT" -w "$1" -U -B 16384 2>/dev/null & TPID=$!
  sleep 1
  systemctl restart 'open5gs-*' 2>/dev/null || true; sleep 12
  "$UERANSIM_DIR/build/nr-gnb" -c "$GNB_CFG" >"$OUT/logs/gnb.log" 2>&1 & GPID=$!
  sleep 5
}
stop_core() {
  pkill -f nr-ue 2>/dev/null || true
  kill "$GPID" 2>/dev/null || true; sleep 2; kill "$TPID" 2>/dev/null || true; sleep 1
}
