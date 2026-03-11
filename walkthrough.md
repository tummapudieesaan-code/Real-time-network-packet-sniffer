# Walkthrough — Real-Time Network Packet Sniffer

## What Was Created

| File | Purpose |
|---|---|
| [packet_sniffer.py](file:///c:/Users/lenovo/OneDrive/Desktop/Real-Time%20Network%20Packet%20Sniffer/packet_sniffer.py) | Core sniffer — captures and displays packets in real time |
| [requirements.txt](file:///c:/Users/lenovo/OneDrive/Desktop/Real-Time%20Network%20Packet%20Sniffer/requirements.txt) | Lists `scapy` as the sole dependency |
| [README.md](file:///c:/Users/lenovo/OneDrive/Desktop/Real-Time%20Network%20Packet%20Sniffer/README.md) | Full project documentation |

## Key Features in [packet_sniffer.py](file:///c:/Users/lenovo/OneDrive/Desktop/Real-Time%20Network%20Packet%20Sniffer/packet_sniffer.py)

- **All 13 algorithm steps** from the reference doc are implemented and annotated in comments
- **4-layer architecture** (Interface → Capture → Processing → Display) as described in the System Architecture doc
- **Protocol detection**: TCP, UDP, ICMP, and OTHER — color-coded in terminal
- **CLI arguments**: `--interface`, `--count`, `--filter`, `--log`, `--verbose`
- **CSV logging**: Optional packet logging to file
- **Graceful shutdown**: Ctrl+C prints a capture summary (packet counts, duration, pps)
- **Error handling**: `PermissionError`, missing Scapy import, `OSError` for bad interfaces
- **Windows ANSI support**: Enables color codes on Windows 10+

## How to Run

```bash
pip install -r requirements.txt
python packet_sniffer.py              # Run as Administrator
python packet_sniffer.py --help       # See all options
```

## Verification

- Code was reviewed for syntax correctness (Python is not installed on this machine, so runtime tests were not possible)
- All imports, function definitions, and control flow are standard Python 3.8+ compatible
