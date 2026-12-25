import unittest

from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, Ether

from packetscope.core import PortScanDetector, Store, parse_packet


def syn(port, at=100.0, flags="S"):
    pkt = Ether() / IP(src="10.0.0.5", dst="10.0.0.1") / TCP(dport=port, flags=flags)
    pkt.time = at
    return pkt


class ParseTests(unittest.TestCase):
    def test_tcp(self):
        p = parse_packet(syn(80))
        self.assertEqual((p["protocol"], p["dport"], p["syn"]), ("TCP", 80, True))

    def test_syn_ack_is_not_an_attempt(self):
        self.assertFalse(parse_packet(syn(80, flags="SA"))["syn"])

    def test_dns(self):
        pkt = Ether() / IP() / UDP(dport=53) / DNS(qd=DNSQR(qname="example.com"))
        p = parse_packet(Ether(bytes(pkt)))
        self.assertEqual(p["protocol"], "DNS")
        self.assertIn("example.com", p["info"])

    def test_arp(self):
        self.assertEqual(parse_packet(Ether() / ARP(pdst="10.0.0.1"))["protocol"], "ARP")


class ScanTests(unittest.TestCase):
    def run_scan(self, gap, ports=range(1, 31)):
        detector = PortScanDetector()
        results = [detector.check(parse_packet(syn(port, 100 + i * gap)))
                   for i, port in enumerate(ports)]
        return [r for r in results if r]

    def test_fast_scan_alerts_once(self):
        self.assertEqual(len(self.run_scan(0.1)), 1)

    def test_slow_traffic_is_quiet(self):
        self.assertEqual(self.run_scan(5), [])

    def test_repeated_port_is_quiet(self):
        self.assertEqual(self.run_scan(0.1, [443] * 30), [])


class StoreTests(unittest.TestCase):
    def test_filter_and_counts(self):
        store = Store()
        store.add(syn(80))
        store.add(syn(443))
        snap = store.snapshot("443")
        self.assertEqual(snap["total"], 2)
        self.assertEqual(len(snap["packets"]), 1)


if __name__ == "__main__":
    unittest.main()
