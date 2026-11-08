# Scripts

| Folder | Content |
|---|---|
| `collect/` | Capture scripts. `env.sh` holds shared settings, `gen_normal.sh` collects normal traffic, `gen_attack.sh` collects one attack run |
| `attack/` | Attack clients that issue SBI requests over h2c. `SPOOF_UA` sets the user agent to impersonate a legitimate NF |
| `process/` | `pcap_to_records.py` converts a capture into invocation records, `make_labels.py` assigns attack labels, `extract_ue.py` recovers the UE ground truth |
| `patches/` | Local fixes to UERANSIM master at commit `2a3ef81` |

## Testbed

1. Install Open5GS v2.8.0 with its default loopback SBI addresses (port 7777, h2c) and register test subscribers starting at IMSI 999700000000001.
2. Build UERANSIM at commit `2a3ef81` with the patch applied.
   ```bash
   git clone https://github.com/aligungr/UERANSIM && cd UERANSIM
   git checkout 2a3ef81 && git apply ../patches/ueransim-2a3ef81.patch && make
   ```
   The patch makes the gNB fall back to the first connected AMF when an initial NAS message carries no requested slice. It also makes the gNB and UE log socket errors on the radio-link simulation channel instead of terminating.
3. Install tcpdump, tshark, and `pip install -r requirements.txt`.

## Collection

Run as root because the scripts restart the Open5GS services and capture on the loopback interface. Output goes to `$OUT` (default `../out`) with the same layout as the dataset.

```bash
sudo ./collect/gen_normal.sh 30
sudo ./collect/gen_attack.sh nf_deletion 30
```

## Processing the released captures

```bash
python process/pcap_to_records.py ../pcap/normal_30ue.pcap -o normal_30ue.json
python process/extract_ue.py ue_truth ../pcap/normal_30ue.pcap
python process/make_labels.py --all .. --check
```

The last command regenerates the labels of every attack run from the released records, captures, and attack windows and compares them with the released labels.
