"""Run with: python -m packetscope --demo"""
import argparse
import io
import json
import random
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from scapy.all import (DNS, DNSQR, ICMP, IP, TCP, UDP, AsyncSniffer, Ether,
                       PcapReader, conf, wrpcap)

from .core import Store

PAGE = Path(__file__).with_name("dashboard.html")


def make_handler(store):
    class Handler(BaseHTTPRequestHandler):
        def send(self, body, content_type, extra=None):
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # Reject other host names so websites cannot read captures (DNS rebinding).
            host = self.headers.get("Host", "").split(":")[0]
            if host not in ("127.0.0.1", "localhost"):
                return self.send_error(403)
            url = urlparse(self.path)
            if url.path == "/":
                self.send(PAGE.read_bytes(), "text/html; charset=utf-8")
            elif url.path == "/api/data":
                text = parse_qs(url.query).get("filter", [""])[0]
                self.send(json.dumps(store.snapshot(text)).encode(), "application/json")
            elif url.path == "/export.pcap":
                with store.lock:
                    packets = list(store.raw)
                if not packets:
                    return self.send_error(404, "No packets captured yet")
                buffer = io.BytesIO()
                buffer.close = lambda: None  # keep it readable after wrpcap
                wrpcap(buffer, packets)
                self.send(buffer.getvalue(), "application/vnd.tcpdump.pcap",
                          {"Content-Disposition": "attachment; filename=capture.pcap"})
            else:
                self.send_error(404)

        def log_message(self, *args):
            pass

    return Handler


def demo_traffic(store):
    """Feed made-up packets into the store. Nothing is sent on the network."""
    me, count = "192.168.1.10", 0
    while True:
        count += 1
        web = Ether() / IP(src=me, dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="PA")
        dns = Ether() / IP(src=me, dst="8.8.8.8") / UDP(sport=50001, dport=53) / DNS(qd=DNSQR(qname="example.com"))
        ping = Ether() / IP(src=me, dst="192.168.1.1") / ICMP()
        store.add(random.choice([web, web, dns, ping]))
        if count % 40 == 0:  # fake port scan
            for port in range(20, 45):
                store.add(Ether() / IP(src="192.168.1.66", dst=me) / TCP(dport=port, flags="S"))
        time.sleep(0.25)


def main():
    parser = argparse.ArgumentParser(prog="packetscope", description="Mini packet analyser")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--demo", action="store_true", help="use fake traffic")
    source.add_argument("--read", metavar="FILE", help="open a .pcap file")
    source.add_argument("--list", action="store_true", help="list network interfaces")
    parser.add_argument("--iface", help="interface to capture on")
    parser.add_argument("--bpf", help='capture filter, e.g. "tcp port 443"')
    parser.add_argument("--port", type=int, default=8000, help="dashboard port")
    args = parser.parse_args()

    if args.list:
        print(conf.ifaces)
        return

    store = Store()
    # Windows would otherwise let two programs share one port without any error.
    ThreadingHTTPServer.allow_reuse_address = sys.platform != "win32"
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(store))
    sniffer = None

    if args.demo:
        threading.Thread(target=demo_traffic, args=(store,), daemon=True).start()
    elif args.read:
        with PcapReader(args.read) as reader:
            for pkt in reader:
                store.add(pkt)
    else:
        sniffer = AsyncSniffer(iface=args.iface, filter=args.bpf, prn=store.add, store=False)
        sniffer.start()
        time.sleep(1)
        if not sniffer.thread.is_alive():
            server.server_close()
            raise SystemExit("Capture failed. Install Npcap and run the terminal as Administrator.")

    print(f"Dashboard: http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
        if sniffer and sniffer.running:
            sniffer.stop()


if __name__ == "__main__":
    main()