# Multi-UE Concurrency Dataset for 5G Core NF Interaction Anomaly Detection

SBI (Service-Based Interface) invocations between 5G core network functions (NFs), captured on an Open5GS and UERANSIM testbed in which the number of concurrently attached UEs is a controlled variable (1, 5, 10, 20, 30). The dataset provides raw captures, invocation records, per-invocation attack labels for five attack scenarios, and per-invocation UE ground truth for normal traffic.

Paper: *A Multi-UE Concurrency Dataset for 5G Core NF Interaction Anomaly Detection* (submitted to IEEE/IFIP NOMS 2027).

License: the data (`pcap/`, `records/`, `labels/`, `meta/`, `ue_truth/`, `summary.csv`) are released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) (see `LICENSE`). The scripts in `scripts/` are released under the MIT license (see `scripts/LICENSE`), except for `scripts/patches/ueransim-2a3ef81.patch`, which modifies UERANSIM and therefore follows UERANSIM's [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.html) license.

## Layout

`s` is a scenario name and `N` the number of concurrent UEs.

| Path | Content |
|---|---|
| `pcap/s_Nue.pcap` | Raw SBI capture on the loopback interface, TCP port 7777, HTTP/2 cleartext (h2c) |
| `records/s_Nue.json` | Invocation records |
| `labels/s_Nue.csv` | `call_id, start_time, label` (attack scenarios only, 1 = attacker invocation) |
| `meta/s_Nue.txt` | Attack window `start end` in epoch seconds (attack scenarios only) |
| `ue_truth/normal_Nue.csv` | `call_id, start_time, ue, source` (normal traffic only) |
| `summary.csv` | Invocations and positives per file |
| `scripts/` | Collection, attack, and processing scripts and the UERANSIM patch (see `scripts/README.md`) |

Records, labels, and ground truth are joined by `call_id`, which is `<tcp.stream>-<http2.streamid>` in the corresponding capture.

## Scenarios

Invocations / positives per concurrency level.

| `s` | Description | 1 UE | 5 UE | 10 UE | 20 UE | 30 UE |
|---|---|---|---|---|---|---|
| `normal` | Normal UE procedures only | 900 | 6,171 | 4,045 | 8,247 | 12,094 |
| `unknown_registration` | Unknown caller: rogue NF registers a forged AUSF profile with the NRF | 990 / 119 | 2,527 / 119 | 4,404 / 119 | 8,269 / 119 | 12,023 / 119 |
| `unknown_paced` | Unknown caller: paced retrieval of authentication data from the UDR | 1,018 / 420 | 2,001 / 360 | 3,345 / 440 | 5,886 / 440 | 8,357 / 420 |
| `unknown_burst` | Unknown caller: burst retrieval of the same data | 1,761 / 1,140 | 2,366 / 720 | 3,983 / 1,080 | 6,558 / 1,140 | 9,041 / 1,080 |
| `recombination` | Compromised PCF retrieves authentication data from the UDR | 1,301 / 660 | 2,320 / 620 | 3,562 / 640 | 6,139 / 680 | 8,603 / 660 |
| `rate_anomaly` | Compromised AMF floods NF status updates to the NRF | 1,330 / 581 | 2,533 / 856 | 3,509 / 508 | 6,246 / 708 | 8,980 / 833 |
| `nf_deletion` | Compromised AMF deletes NF profiles registered with the NRF | 1,501 / 850 | 2,582 / 825 | 3,811 / 850 | 6,363 / 875 | 8,924 / 900 |
| `ue_info_theft` | Compromised AMF authenticates a target subscriber via the AUSF and reads its data from the UDM | 6,501 / 1,950 | 7,568 / 1,950 | 8,776 / 1,950 | 11,347 / 1,950 | 13,904 / 1,950 |

The three `unknown_*` runs together form the unknown-caller scenario of the paper.

## Record schema

Each record file is a JSON list in the trace format of the 5GCGuard dataset. Every element holds exactly one invocation in `nodes`, and `edges` is empty because the captured invocations carry no causal links.

| Field | Description |
|---|---|
| `call_id` | Invocation identifier, `<tcp.stream>-<http2.streamid>` |
| `start_time` | Request time, epoch milliseconds |
| `caller` | Calling NF type from the User-Agent header, or `unknown` if the user agent is missing or not a known NF type |
| `callee` | Called NF, from the service prefix of the request path |
| `http_method` | HTTP method |
| `operation_name` | URI template; SUPIs, SUCIs, and resource IDs are replaced with placeholders such as `{supi}` and `{id}` |
| `status_code` | Response status |
| `is_error` | 1 if the response is an error |

Records carry no UE identity.

## Labeling rules

Only invocations issued by the attacker are positive. Normal invocations processed during an attack, including those that legitimate NFs issue in reaction to it, are negative.

- `unknown_*`: invocations from an `unknown` caller inside the attack window.
- `recombination`: invocations in which the PCF retrieves authentication data. A PCF never does so in normal traffic.
- `rate_anomaly`: AMF requests to the NF-instance resources of the NRF inside the attack window.
- `nf_deletion`, `ue_info_theft`: requests that are the only request on a TCP connection opened inside the attack window. The attack client opens a new connection per request, whereas legitimate NFs keep persistent connections, most of which are established at start-up. Every positive matches a request type of the attack client.

## UE ground truth

`ue` is the SUPI of the UE that the invocation belongs to. `source` records the step that attributed it: `path` (SUPI in the request path), `body` (SUPI or null-scheme SUCI in the request body), or `resource-id` (propagated through resource identifiers returned in `Location` headers). Both fields are empty for NRF management calls, which belong to no UE. The ground truth is intended for analysis and evaluation, not as a detector input.

## Notes

- Each capture starts with a few `unknown` callers (8–12 in each normal capture). These are the deregistrations (`DELETE /nnrf-nfm/v1/nf-instances/{id}`) that the NFs send to the NRF when they are restarted at the start of a capture. They travel on connections opened before the capture started, so their HPACK-compressed User-Agent header cannot be decoded. They are negative.
- The `rate_anomaly` window rule also labels the few regular AMF requests to the NRF that fall inside the window, at most about 2% of the positives.
- In `nf_deletion` and `ue_info_theft`, NF instance IDs created by the attack client are replaced with `{id}`.
- The attack windows of the `unknown_*` runs were not stored at collection time. Their `meta` files are derived from the first and last invocation of the attack portion separated by the record converter.
- Captures last about 145 s, except `normal_5ue`, which lasts 360 s.

## Testbed

Open5GS v2.8.0, UERANSIM master at commit `2a3ef81` with two patches (gNB AMF-selection fallback for initial NAS messages without a requested slice; tolerance of socket errors on the radio-link simulation channel), Ubuntu 24.04. All NFs run on one host and communicate over h2c. In each cycle, N UEs start together, register, establish a PDU session, hold it for 18 s, and are terminated; the next cycle starts 3 s later.
