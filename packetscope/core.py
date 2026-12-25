"""Packet decoding, statistics and port scan detection."""
import threading
import time
from collections import Counter, deque

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, IPv6


def parse_packet(pkt):
    """Turn a Scapy packet into a small dictionary."""
    info = {
        "time": float(pkt.time),
        "src": "-", "dst": "-", "sport": None, "dport": None,
        "protocol": "OTHER", "length": len(pkt), "info": pkt.summary(),
        "syn": False,
    }
    if ARP in pkt:
        info.update(src=pkt[ARP].psrc, dst=pkt[ARP].pdst, protocol="ARP")
        return info

    if IP in pkt:
        info.update(src=pkt[IP].src, dst=pkt[IP].dst, protocol="IP")
    elif IPv6 in pkt:
        info.update(src=pkt[IPv6].src, dst=pkt[IPv6].dst, protocol="IPv6")

    if TCP in pkt:
        flags = pkt[TCP].flags
        info.update(sport=pkt[TCP].sport, dport=pkt[TCP].dport, protocol="TCP")
        # A connection attempt has SYN set and ACK not set.
        info["syn"] = bool(flags & 0x02) and not bool(flags & 0x10)
        info["info"] = f"TCP flags={flags}"
    elif UDP in pkt:
        info.update(sport=pkt[UDP].sport, dport=pkt[UDP].dport, protocol="UDP")
        info["info"] = "UDP datagram"
    elif ICMP in pkt:
        info.update(protocol="ICMP", info=f"ICMP type={pkt[ICMP].type}")

    if DNS in pkt:
        info["protocol"] = "DNS"
        if DNSQR in pkt:
            name = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
            kind = "response" if pkt[DNS].qr else "query"
            info["info"] = f"DNS {kind} {name}"
    return info


class PortScanDetector:
    """Alert when one host tries many ports on another in a short time."""

    def __init__(self, threshold=15, window=10.0):
        self.threshold = threshold
        self.window = window
        self.attempts = {}
        self.last_alert = {}

    def check(self, p):
        if not p["syn"]:
            return None
        key = (p["src"], p["dst"])
        now = p["time"]
        events = self.attempts.setdefault(key, deque())
        events.append((now, p["dport"]))
        while events and now - events[0][0] > self.window:
            events.popleft()
        ports = {port for _, port in events}
        if len(ports) < self.threshold:
            return None
        if now - self.last_alert.get(key, float("-inf")) < self.window:
            return None
        self.last_alert[key] = now
        return {
            "time": now,
            "message": f"Possible port scan: {key[0]} tried {len(ports)} ports on {key[1]}",
        }


class Store:
    """Thread-safe memory of recent packets."""

    def __init__(self, max_packets=2000):
        self.lock = threading.Lock()
        self.packets = deque(maxlen=max_packets)
        self.raw = deque(maxlen=max_packets)
        self.alerts = deque(maxlen=50)
        self.protocols = Counter()
        self.talkers = Counter()
        self.total = 0
        self.total_bytes = 0
        self.detector = PortScanDetector()
        self.started = time.time()

    def add(self, pkt):
        p = parse_packet(pkt)
        with self.lock:
            self.total += 1
            self.total_bytes += p["length"]
            p["id"] = self.total
            self.protocols[p["protocol"]] += 1
            self.talkers[p["src"]] += 1
            self.packets.append(p)
            self.raw.append(pkt)
            alert = self.detector.check(p)
            if alert:
                self.alerts.appendleft(alert)

    def snapshot(self, text="", limit=100):
        text = text.lower()
        with self.lock:
            rows = []
            for p in reversed(self.packets):
                haystack = " ".join(str(p[k]) for k in
                                    ("src", "dst", "sport", "dport", "protocol", "info"))
                if text in haystack.lower():
                    rows.append(p)
                    if len(rows) == limit:
                        break
            return {
                "total": self.total,
                "bytes": self.total_bytes,
                "protocols": dict(self.protocols),
                "talkers": self.talkers.most_common(5),
                "alerts": list(self.alerts),
                "packets": rows,
            }
