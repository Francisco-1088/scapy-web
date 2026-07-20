#!/usr/bin/env python3
"""
scapy-web — a browser front-end for Scapy packet crafting & traffic generation.

A thin FastAPI service that wraps Scapy so the UI can:
  * introspect every Scapy layer and its fields,
  * build packets from a layered spec OR a raw Scapy expression,
  * preview (summary / show() tree / hexdump) without sending,
  * fire traffic by count, for a duration, or continuously, with an interval,
  * optionally wait for and report responses (sr1/srp1),
  * stream a live send log over a WebSocket, and stop jobs mid-flight.

Real packet transmission needs raw sockets — run with sudo for L2/raw sends.
Use "Dry run" in the UI to build & log packets without touching the wire.

Intended for authorized testing of your own network stack.
"""
from __future__ import annotations

import asyncio
import io
import os
import threading
import time
import traceback
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# --- Scapy import (heavy; do it once at startup) --------------------------------
import scapy.all as scapy
from scapy.packet import Packet, Raw

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = FastAPI(title="scapy-web", version="1.0.0")


# ============================ Layer introspection ===============================

# Curated ordering so the most useful layers surface first in the UI.
COMMON_LAYERS = [
    "Ether", "Dot1Q", "ARP", "LLC", "STP",
    "IP", "IPv6", "IPOption",
    "TCP", "UDP", "SCTP",
    "ICMP", "ICMPv6EchoRequest", "ICMPv6ND_NS", "ICMPv6ND_RA",
    "DNS", "DNSQR", "DNSRR",
    "BOOTP", "DHCP", "DHCP6_Solicit",
    "NTP", "SNMP", "TFTP",
    "Dot11", "Dot11Beacon", "Dot11Deauth", "RadioTap",
    "Raw", "Padding",
]


def _jsonable(v: Any) -> Any:
    """Best-effort convert a Scapy default value into something JSON-safe."""
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, bytes):
        try:
            return v.decode("latin-1")
        except Exception:
            return v.hex()
    try:
        return str(v)
    except Exception:
        return f"<{v.__class__.__name__}>"


def _layer_fields(cls: type) -> list[dict]:
    out = []
    for f in getattr(cls, "fields_desc", []) or []:
        out.append(
            {
                "name": getattr(f, "name", "?"),
                "type": f.__class__.__name__,
                "default": _jsonable(getattr(f, "default", None)),
            }
        )
    return out


def _all_layer_classes() -> dict[str, type]:
    classes: dict[str, type] = {}
    for name in dir(scapy):
        obj = getattr(scapy, name)
        if isinstance(obj, type) and issubclass(obj, Packet) and obj is not Packet:
            classes[name] = obj
    return classes


_LAYER_CLASSES = _all_layer_classes()


def get_layer_class(name: str) -> type:
    cls = _LAYER_CLASSES.get(name)
    if cls is None:
        raise ValueError(f"Unknown layer: {name!r}")
    return cls


# ============================ Packet construction ===============================

def _coerce(value: Any) -> Any:
    """Turn a UI string into the most natural Python value Scapy will accept."""
    if not isinstance(value, str):
        return value
    s = value.strip()
    if s == "":
        return None
    low = s.lower()
    if low in ("true", "false"):
        return low == "true"
    # int, allowing 0x / 0o / 0b prefixes
    try:
        return int(s, 0)
    except ValueError:
        pass
    try:
        f = float(s)
        return f
    except ValueError:
        pass
    return s


def _safe_eval_ns() -> dict:
    ns = {k: getattr(scapy, k) for k in dir(scapy) if not k.startswith("_")}
    # A few harmless builtins commonly used inside expressions.
    ns["__builtins__"] = {
        "len": len, "range": range, "bytes": bytes, "str": str, "int": int,
        "float": float, "list": list, "tuple": tuple, "dict": dict, "bool": bool,
        "chr": chr, "ord": ord, "hex": hex, "sum": sum, "min": min, "max": max,
        "True": True, "False": False, "None": None,
    }
    return ns


def build_packet(spec: dict) -> Packet:
    """Build a Scapy packet from either an expression or a layer stack."""
    mode = spec.get("mode", "builder")
    if mode == "expression":
        expr = (spec.get("expression") or "").strip()
        if not expr:
            raise ValueError("Expression is empty.")
        pkt = eval(expr, _safe_eval_ns())  # noqa: S307 — local tool, restricted ns
        if not isinstance(pkt, Packet):
            raise ValueError("Expression did not evaluate to a Scapy packet.")
        return pkt

    pkt: Optional[Packet] = None
    for layer in spec.get("layers", []):
        cls = get_layer_class(layer["name"])
        kwargs = {}
        for k, v in (layer.get("fields") or {}).items():
            cv = _coerce(v)
            if cv is not None:
                kwargs[k] = cv
        inst = cls(**kwargs)
        pkt = inst if pkt is None else pkt / inst

    payload = spec.get("payload")
    if payload:
        rp = Raw(load=payload.encode("latin-1", "ignore") if isinstance(payload, str) else payload)
        pkt = rp if pkt is None else pkt / rp

    if pkt is None:
        raise ValueError("Nothing to build — add at least one layer or a payload.")
    return pkt


def is_l2(pkt: Packet) -> bool:
    for name in ("Ether", "Dot11", "RadioTap", "LLC", "CookedLinux"):
        cls = _LAYER_CLASSES.get(name)
        if cls is not None and pkt.haslayer(cls):
            return True
    return False


def preview_packet(pkt: Packet) -> dict:
    show_buf = io.StringIO()
    with redirect_stdout(show_buf):
        pkt.show()
    try:
        hexdump = scapy.hexdump(pkt, dump=True)
    except Exception:
        hexdump = ""
    return {
        "summary": pkt.summary(),
        "show": show_buf.getvalue(),
        "hexdump": hexdump,
        "length": len(pkt),
        "layers": [l.__class__.__name__ for l in _iter_layers(pkt)],
        "l2": is_l2(pkt),
        "repr": pkt.command() if hasattr(pkt, "command") else repr(pkt),
    }


def _iter_layers(pkt: Packet):
    l = pkt
    while l:
        yield l
        l = l.payload if isinstance(l.payload, Packet) and l.payload.name != "NoPayload" else None
        if l is not None and l.__class__.__name__ == "NoPayload":
            break


# ================================ Job runner ====================================

class SendConfig(BaseModel):
    spec: dict
    mode: str = "count"          # count | duration | continuous
    count: int = 1
    duration: float = 5.0        # seconds (mode=duration)
    interval: float = 0.0        # seconds between packets
    iface: Optional[str] = None
    expect_response: bool = False
    timeout: float = 2.0
    dry_run: bool = False


class Job:
    def __init__(self, cfg: SendConfig):
        self.id = uuid.uuid4().hex[:12]
        self.cfg = cfg
        self.logs: list[dict] = []
        self.status = "pending"   # pending | running | done | stopped | error
        self.sent = 0
        self.received = 0
        self.errors = 0
        self.started_at: Optional[float] = None
        self.finished_at: Optional[float] = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def log(self, kind: str, msg: str, **extra):
        with self._lock:
            self.logs.append({"i": len(self.logs), "t": time.time(), "kind": kind, "msg": msg, **extra})

    def snapshot(self, since: int = 0) -> dict:
        with self._lock:
            return {
                "id": self.id,
                "status": self.status,
                "sent": self.sent,
                "received": self.received,
                "errors": self.errors,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "logs": self.logs[since:],
                "log_count": len(self.logs),
            }

    def stop(self):
        self._stop.set()

    # --- worker --------------------------------------------------------------
    def run(self):
        cfg = self.cfg
        self.status = "running"
        self.started_at = time.time()
        try:
            self.log("info", f"Job started — mode={cfg.mode} "
                             f"{'DRY RUN (no packets sent)' if cfg.dry_run else 'LIVE'}")
            while not self._stop.is_set():
                if cfg.mode == "count" and self.sent >= cfg.count:
                    break
                if cfg.mode == "duration" and (time.time() - self.started_at) >= cfg.duration:
                    break

                # Rebuild each iteration so Scapy Rand* fields re-randomize.
                try:
                    pkt = build_packet(cfg.spec)
                except Exception as e:
                    self.errors += 1
                    self.log("error", f"Build failed: {e}")
                    break

                if cfg.dry_run:
                    self.sent += 1
                    self.log("sent", f"#{self.sent} (dry) {pkt.summary()}", length=len(pkt))
                else:
                    try:
                        self._transmit(pkt, cfg)
                    except PermissionError:
                        self.errors += 1
                        self.log("error", "Permission denied — raw sockets require sudo. "
                                          "Run the server with sudo, or enable Dry run.")
                        break
                    except Exception as e:
                        self.errors += 1
                        self.log("error", f"Send error: {e}")

                if cfg.interval > 0 and not self._stop.is_set():
                    # Interruptible sleep.
                    self._stop.wait(cfg.interval)

            self.status = "stopped" if self._stop.is_set() else "done"
        except Exception:
            self.status = "error"
            self.log("error", "Fatal:\n" + traceback.format_exc())
        finally:
            self.finished_at = time.time()
            self.log("info", f"Job {self.status} — sent={self.sent} "
                             f"received={self.received} errors={self.errors}")

    def _transmit(self, pkt: Packet, cfg: SendConfig):
        l2 = is_l2(pkt)
        kw = {"verbose": 0}
        if cfg.iface:
            kw["iface"] = cfg.iface
        if cfg.expect_response:
            fn = scapy.srp1 if l2 else scapy.sr1
            ans = fn(pkt, timeout=cfg.timeout, **kw)
            self.sent += 1
            if ans is not None:
                self.received += 1
                self.log("recv", f"#{self.sent} → {pkt.summary()}  ⇐  {ans.summary()}", length=len(pkt))
            else:
                self.log("sent", f"#{self.sent} → {pkt.summary()}  ⇐  (no response, {cfg.timeout}s)", length=len(pkt))
        else:
            fn = scapy.sendp if l2 else scapy.send
            fn(pkt, **kw)
            self.sent += 1
            self.log("sent", f"#{self.sent} {'L2' if l2 else 'L3'} {pkt.summary()}", length=len(pkt))


JOBS: dict[str, Job] = {}


# ================================ API routes ====================================

@app.get("/api/env")
def api_env():
    try:
        ifaces = scapy.get_if_list()
    except Exception:
        ifaces = []
    try:
        default_iface = str(scapy.conf.iface)
    except Exception:
        default_iface = None
    return {
        "root": (hasattr(os, "geteuid") and os.geteuid() == 0),
        "interfaces": ifaces,
        "default_iface": default_iface,
        "scapy_version": scapy.conf.version,
        "platform": os.uname().sysname if hasattr(os, "uname") else os.name,
    }


@app.get("/api/layers")
def api_layers():
    common, other = [], []
    seen = set()
    for name in COMMON_LAYERS:
        cls = _LAYER_CLASSES.get(name)
        if cls is not None:
            common.append({"name": name, "fields": _layer_fields(cls)})
            seen.add(name)
    for name in sorted(_LAYER_CLASSES):
        if name in seen:
            continue
        other.append({"name": name, "fields": _layer_fields(_LAYER_CLASSES[name])})
    return {"common": common, "other": other}


@app.post("/api/preview")
def api_preview(spec: dict):
    try:
        pkt = build_packet(spec)
        return preview_packet(pkt)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": str(e)})


@app.post("/api/jobs")
def api_start_job(cfg: SendConfig):
    # Validate the packet builds before we spin a thread.
    try:
        build_packet(cfg.spec)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": f"Packet build failed: {e}"})
    job = Job(cfg)
    JOBS[job.id] = job
    threading.Thread(target=job.run, name=f"job-{job.id}", daemon=True).start()
    return {"id": job.id}


@app.get("/api/jobs/{job_id}")
def api_job(job_id: str, since: int = 0):
    job = JOBS.get(job_id)
    if not job:
        return JSONResponse(status_code=404, content={"error": "no such job"})
    return job.snapshot(since)


@app.post("/api/jobs/{job_id}/stop")
def api_stop_job(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        return JSONResponse(status_code=404, content={"error": "no such job"})
    job.stop()
    return {"ok": True}


@app.websocket("/ws/jobs/{job_id}")
async def ws_job(ws: WebSocket, job_id: str):
    await ws.accept()
    job = JOBS.get(job_id)
    if not job:
        await ws.send_json({"error": "no such job"})
        await ws.close()
        return
    since = 0
    try:
        while True:
            snap = job.snapshot(since)
            since = snap["log_count"]
            await ws.send_json(snap)
            if job.status in ("done", "stopped", "error"):
                # flush any final logs
                final = job.snapshot(since)
                if final["logs"]:
                    await ws.send_json(final)
                break
            await asyncio.sleep(0.2)
    except WebSocketDisconnect:
        pass
    finally:
        try:
            await ws.close()
        except Exception:
            pass


# ============================== Static frontend =================================

@app.get("/")
def index():
    return FileResponse(str(FRONTEND_DIR / "index.html"))


app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


if __name__ == "__main__":
    import uvicorn
    host = os.environ.get("SCAPY_WEB_HOST", "127.0.0.1")
    port = int(os.environ.get("SCAPY_WEB_PORT", "8778"))
    uvicorn.run(app, host=host, port=port, log_level="info")
