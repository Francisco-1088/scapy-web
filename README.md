# scapy-web · packet forge

A browser front-end for [Scapy](https://scapy.net/) for crafting packets and
generating test traffic against a network — built to exercise network features
in a Meter stack (DNS, DHCP, ARP/roaming, VLAN, ICMP, IDS/IPS signatures, etc.).

The browser can't touch raw sockets, so this is a tiny **FastAPI + Scapy**
backend with a self-contained single-page UI. Every packet is built by *real
Scapy* on the backend, so you get Scapy's full protocol set — not a
reimplementation.

## Features

- **Layer builder** — stack any Scapy layer (Ether, IP/IPv6, TCP/UDP, ICMP,
  ARP, DNS, DHCP, Dot11, …), edit each field with its real default shown as a
  placeholder. Every Scapy layer is searchable, not just the common ones.
- **Scapy expression mode** — drop to a raw expression for the full library:
  `fuzz(IP(dst="10.0.0.1")/UDP()/DNS())`, `RandIP()`, `RandMAC()`, etc.
- **Preview before sending** — `show()` structure tree, hexdump, one-line
  summary, reconstructed Scapy command, and byte length.
- **Transmit controls** — fire a **fixed count**, run **for a duration**, or go
  **continuous**, with a configurable **interval** between packets. Pick the
  egress **interface**, optionally **wait for a response** (sr1/srp1), and a
  **dry-run** switch to build+log without sending.
- **Live console** over WebSocket with sent / received / error counters and a
  **Stop** button.
- **Templates**: TCP SYN, ICMP ping, DNS query, ARP who-has, DHCP Discover, SYN
  flood (randomized source), ICMPv6 echo, VLAN-tagged, fuzzed packets.

## Run

```bash
cd scapy-web
./run.sh          # first run builds a venv and installs deps
# open http://127.0.0.1:8778
```

`./run.sh` alone lets you build, preview, and **dry-run** without privileges.
Real transmission needs raw sockets:

```bash
sudo ./run.sh     # enables live L2/raw sends
```

The header shows whether the server has the privilege for live sends; if not,
use the **Dry run** toggle (packets are built and logged, nothing is sent).

Config: `SCAPY_WEB_HOST` (default `127.0.0.1`), `SCAPY_WEB_PORT` (default `8778`).

## How it maps to Scapy

| UI | Scapy |
|----|-------|
| Layer builder stack | `Layer1(...)/Layer2(...)/Raw(load=…)` |
| Expression mode | `eval` in a Scapy-only namespace |
| Wait for response | `sr1()` (L3) / `srp1()` (L2) |
| Send, no response | `send()` (L3) / `sendp()` (L2) |
| Count / duration / continuous | worker loop, packet rebuilt per iteration so `Rand*` fields re-randomize |

## Notes & safety

- Bind is `127.0.0.1` by default — the UI is local-only. Only expose it beyond
  localhost on a trusted network.
- Expression mode evaluates input in a restricted namespace (Scapy names + a few
  safe builtins, no `__import__`/`open`). It is still a packet-crafting REPL —
  run it only on hosts and networks you're authorized to test.
- Intended for authorized testing of your own infrastructure.
