# Real-Time Network Packet Sniffer — Implementation Plan

Build a complete, well-structured Python packet sniffer using Scapy, following the four reference documents provided.

## Proposed Changes

### Core Script

#### [NEW] [packet_sniffer.py](file:///c:/Users/lenovo/OneDrive/Desktop/Real-Time%20Network%20Packet%20Sniffer/packet_sniffer.py)

The main sniffer implementing the 4-layer architecture from the docs:

1. **Packet Capture Engine** — `scapy.sniff()` with `store=False` and `prn=` callback
2. **Packet Processing Module** — `process_packet(packet)` function:
   - Checks for IP layer → extracts `src`, `dst`
   - Checks TCP / UDP / ICMP → sets protocol string
   - Extracts port numbers when available
   - Extracts payload size
3. **Output Display Module** — Formatted, color-coded terminal output with a running packet counter
4. **Graceful shutdown** — `KeyboardInterrupt` handler to print summary stats on exit
5. **CLI arguments** via `argparse`: `--interface`, `--count`, `--filter`, `--verbose`
6. **Packet logging** — optional `--log` flag to write captured packets to a CSV file

---

### Project Files

#### [NEW] [requirements.txt](file:///c:/Users/lenovo/OneDrive/Desktop/Real-Time%20Network%20Packet%20Sniffer/requirements.txt)

Single dependency: `scapy`

#### [NEW] [README.md](file:///c:/Users/lenovo/OneDrive/Desktop/Real-Time%20Network%20Packet%20Sniffer/README.md)

Covers: overview, features, installation, usage, architecture, limitations, future improvements.

## Verification Plan

### Automated Tests
- `python -c "import packet_sniffer"` — verifies script can be imported without syntax errors
- `python packet_sniffer.py --help` — verifies argparse is working and shows help text

### Manual Verification
- Run `python packet_sniffer.py` as Administrator and observe captured packets while browsing the web
