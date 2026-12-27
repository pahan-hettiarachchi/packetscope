# PacketScope

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6)
![Scapy](https://img.shields.io/badge/Built%20with-Scapy-yellow)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Learning%20project-orange)

A small Wireshark-style packet analyser with a live web dashboard, written in Python.

## Features
- Live capture, or open a saved `.pcap` file
- Recognises TCP, UDP, DNS, ICMP and ARP
- Dashboard with packet table, text filter, protocol chart and top sources
- Port scan alerts (15 or more ports on one host within 10 seconds)
- Export to `.pcap` to open in real Wireshark
- Demo mode that needs no Npcap or administrator rights

## Screenshots

| | |
| --- | --- |
| ![Screenshot 1](screenshots/Screenshot%202026-12-25%20173517.png) | ![Screenshot 2](screenshots/Screenshot%202026-12-25%20174831.png) |
| ![PacketScope capturing the lookup](screenshots/live-capture-with-profile.png) | ![Terminal running](screenshots/terminal-running.png) |

## Setup (Windows)
1. Install [Python](https://www.python.org/downloads/) 3.9 or newer. Tick **Add python.exe to PATH**.
2. Install [Npcap](https://npcap.com/#download) (needed for live capture only).
3. Install [Git](https://git-scm.com/download/win), open Command Prompt and download the project:

```bat
git clone [https://github.com/pahan-hettiarachchi/packetscope.git](https://github.com/pahan-hettiarachchi/packetscope.git)
cd packetscope
```

4. Run:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Run
Start with demo mode:

```bat
python -m packetscope --demo
```

Open http://127.0.0.1:8000 in your browser. Press `Ctrl+C` to stop.

For live capture, open Command Prompt **as Administrator**, go to the folder, then:

```bat
.venv\Scripts\activate
python -m packetscope --list
python -m packetscope --iface "Wi-Fi"
```

Use the interface name shown by `--list`.

| Option | Meaning |
|---|---|
| `--demo` | Fake traffic, including a fake port scan |
| `--read file.pcap` | Analyse a saved capture |
| `--iface NAME` | Interface for live capture |
| `--bpf "tcp port 443"` | Capture only matching packets |
| `--port 9000` | Use another dashboard port |

## Test

Automated tests:

```bat
python -m unittest -v
```

Manual checks:

| Step | Expected result |
|---|---|
| Run `--demo` | Counters rise, and a port scan alert appears in about 10 seconds |
| Type `dns` in the filter | Only DNS rows are listed |
| Click **Download .pcap** | The file opens in Wireshark |
| Live capture, then `nslookup example.com` | A DNS query for `example.com` appears |
| Live capture, then `ping 8.8.8.8` | ICMP packets appear |

## Troubleshooting
| Problem | Fix |
|---|---|
| `python` is not recognised | Reinstall Python with the PATH box ticked |
| Capture fails | Install Npcap and run as Administrator |
| No packets | Pick the correct interface with `--list` |
| Port already in use | Add `--port 9000` |

## Limits
This is a learning tool. It keeps only the latest 2000 packets, decodes a few protocols and cannot read encrypted content such as HTTPS.

## Responsible use
Capture only on networks and devices you own or have permission to monitor. Captures can contain private data, so do not upload them to GitHub.

## License
MIT. See [LICENSE](LICENSE).
````[cite: 15]
