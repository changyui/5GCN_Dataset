#!/usr/bin/env python3
"""
sbi_client.py — h2c (HTTP/2 cleartext, prior-knowledge) client for the Open5GS SBI.

The Open5GS control-plane SBI defaults to h2c without TLS. httpx does not support
h2c, so this uses the hyper-h2 (`h2`) state machine over a raw socket.

Public API:
  cli = client_for("nrf")            # or "udr", "amf", ...
  st, hdrs, body = cli.get(path, headers=None)
  st, hdrs, body = cli.put_json(path, obj)
  st, hdrs, body = cli.delete(path)
  st, hdrs, body = cli.request("PUT", path, body=b"...", headers=[(k,v)])
Returns: (status:int|None, headers:list[(k,v)], body:bytes)

Every request is logged to events.jsonl via common.log_event().
stream= tags the traffic ("normal"|"attack"); defaults to "attack".

Dependency:  pip install h2
"""
from __future__ import annotations
import json as _json
import socket
import time
from pathlib import Path
import sys

import common as C  # noqa: E402

import h2.connection  # noqa: E402
import h2.config      # noqa: E402
import h2.events      # noqa: E402

_RECV = 65535
_TIMEOUT = 8.0


class SbiClient:
    def __init__(self, nf: str):
        self.nf = nf.lower()
        if self.nf not in C.NF_ADDR:
            raise ValueError(f"unknown NF '{nf}'. known={list(C.NF_ADDR)}")
        self.host, self.port = C.NF_ADDR[self.nf]

    # ── low level: single h2c request/response ──────────────────────────────
    def _do(self, method: str, path: str, body: bytes, extra_headers):
        sock = socket.create_connection((self.host, self.port), timeout=_TIMEOUT)
        sock.settimeout(_TIMEOUT)
        cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())

        hdrs = [(":method", method), (":path", path),
                (":scheme", C.SBI_SCHEME),
                (":authority", f"{self.host}:{self.port}")]
        for k, v in (extra_headers or []):
            hdrs.append((k.lower(), v))
        if body:
            hdrs.append(("content-length", str(len(body))))

        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, hdrs, end_stream=(not body))
        if body:
            conn.send_data(sid, body, end_stream=True)
        sock.sendall(conn.data_to_send())

        status = None
        resp_headers: list = []
        chunks: list = []
        done = False
        deadline = time.monotonic() + _TIMEOUT
        while not done and time.monotonic() < deadline:
            try:
                data = sock.recv(_RECV)
            except socket.timeout:
                break
            if not data:
                break
            for ev in conn.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    for k, v in ev.headers:
                        if k == ":status":
                            status = int(v)
                        else:
                            resp_headers.append((k, v))
                elif isinstance(ev, h2.events.DataReceived):
                    chunks.append(ev.data)
                    conn.acknowledge_received_data(
                        ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, (h2.events.StreamEnded,
                                     h2.events.StreamReset,
                                     h2.events.ConnectionTerminated)):
                    done = True
            out = conn.data_to_send()
            if out:
                sock.sendall(out)
        try:
            conn.close_connection()
            sock.sendall(conn.data_to_send())
        except Exception:
            pass
        sock.close()
        return status, resp_headers, b"".join(chunks)

    # ── public API ────────────────────────────────────────────────────────────
    def request(self, method: str, path: str, body: bytes = b"",
                headers=None, stream: str = "attack"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        t0 = time.monotonic()
        try:
            status, resp_headers, data = self._do(method, path, body, headers)
        except Exception as e:
            lat = (time.monotonic() - t0) * 1000
            C.log_event(stream, self.nf, method, path, "ERR", lat, error=type(e).__name__)
            return None, [], str(e).encode()
        lat = (time.monotonic() - t0) * 1000
        C.log_event(stream, self.nf, method, path, status, lat)
        return status, resp_headers, data

    def get(self, path, headers=None, stream: str = "attack"):
        return self.request("GET", path, b"", headers, stream)

    def put_json(self, path, obj, stream: str = "attack"):
        body = _json.dumps(obj).encode("utf-8")
        hd = [("content-type", "application/json")]
        return self.request("PUT", path, body, hd, stream)

    def post_json(self, path, obj, stream: str = "attack"):
        body = _json.dumps(obj).encode("utf-8")
        hd = [("content-type", "application/json")]
        return self.request("POST", path, body, hd, stream)

    def delete(self, path, headers=None, stream: str = "attack"):
        return self.request("DELETE", path, b"", headers, stream)


_CACHE: dict = {}


def client_for(nf: str, **_kw) -> SbiClient:
    key = nf.lower()
    if key not in _CACHE:
        _CACHE[key] = SbiClient(key)
    return _CACHE[key]


if __name__ == "__main__":
    # smoke test: discover the registered UDM instances at the NRF
    nrf = client_for("nrf")
    st, _, body = nrf.get(
        "/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type=AMF",
        stream="normal")
    print("status:", st)
    try:
        js = _json.loads(body)
        print("UDM candidates:", len(js.get("nfInstances", [])))
    except Exception:
        print("body[:200]:", body[:200])
