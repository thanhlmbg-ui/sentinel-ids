"""Tạo demo/synthetic_portscan.pcap: lưu lượng TỔNG HỢP trong dải 10.0.0.0/24, chỉ ghi file, không gửi gói nào ra mạng.
Gồm 200 lượt SYN bị từ chối (giống quét cổng) và 40 phiên truy vấn DNS thường."""
import sys
from pathlib import Path
R = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(R / "poc/tests"))
import capture_factory as cf
p, scanner, server, dns = [], "10.0.0.66", "10.0.0.20", "10.0.0.53"
for i in range(200):
    t = cf.T0 + i * 1000; p += [(t, cf.tcp(scanner, server, 40000 + i, 20 + i, "SYN", 29200, hdr=40)), (t + 47, cf.tcp(server, scanner, 20 + i, 40000 + i, "RST+ACK", 0))]
for i in range(40):
    c = f"10.0.0.{100 + i % 8}"; t = cf.T0 + 300_000 + i * 90_000; p += [(t, cf.udp(c, dns, 50000 + i, 53, b"q" * 34)), (t + 100, cf.udp(c, dns, 50000 + i, 53, b"q" * 34)), (t + 21_000, cf.udp(dns, c, 53, 50000 + i, b"r" * 120)), (t + 21_100, cf.udp(dns, c, 53, 50000 + i, b"r" * 120))]
out = R / "demo/synthetic_portscan.pcap"; out.parent.mkdir(exist_ok=True); cf.pcap(out, sorted(p, key=lambda x: x[0])); print(out.relative_to(R), len(p), "packets")
