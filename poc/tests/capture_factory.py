"""Tạo PCAP/PCAPNG TỔNG HỢP cho kiểm thử. Địa chỉ thuộc dải riêng 10.0.0.0/8, không phải lưu lượng thật."""
import struct
C, S = "10.0.0.1", "10.0.0.2"
F = {"FIN": 1, "SYN": 2, "RST": 4, "PSH": 8, "ACK": 16, "URG": 32}
def eth(ip, etype=0x0800, pad=True):
    f = b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01" + struct.pack(">H", etype) + ip
    return f + b"\0" * (60 - len(f)) if pad and len(f) < 60 else f
def ip4(src, dst, proto, body, frag=0):
    a = lambda s: bytes(map(int, s.split(".")))
    return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, frag, 64, proto, 0) + a(src) + a(dst) + body
def tcp(src, dst, sp, dp, flags, win, data=b"", hdr=20, pad=True):
    fl = sum(F[x] for x in flags.split("+"))
    return eth(ip4(src, dst, 6, struct.pack(">HHIIBBHHH", sp, dp, 1, 1, hdr // 4 << 4, fl, win, 0, 0) + b"\x01" * (hdr - 20) + data), pad=pad)
def udp(src, dst, sp, dp, data): return eth(ip4(src, dst, 17, struct.pack(">HHHH", sp, dp, 8 + len(data), 0) + data))
def pcap(path, pkts, link=1, magic=0xA1B2C3D4, e="<"):
    mul = 1000 if magic == 0xA1B23C4D else 1
    with open(path, "wb") as f:
        f.write(struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 262144, link))
        for t, d in pkts: f.write(struct.pack(e + "IIII", t // 10**6, t % 10**6 * mul, len(d), len(d)) + d)
    return path
def pcapng(path, pkts, e="<", tsresol=None, links=(1,), extra_ns=0):
    def block(t, b): b += b"\0" * (-len(b) % 4); n = len(b) + 12; return struct.pack(e + "II", t, n) + b + struct.pack(e + "I", n)
    opt = (struct.pack(e + "HHB3x", 9, 1, tsresol) + struct.pack(e + "HH", 0, 0)) if tsresol is not None else b""
    with open(path, "wb") as f:
        f.write(block(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1) + struct.pack(e + "HH", 4, 4) + b"test" + struct.pack(e + "HH", 0, 0)))
        for l in links: f.write(block(1, struct.pack(e + "HHI", l, 0, 0) + opt))
        f.write(block(4, struct.pack(e + "HH", 0, 0)))            # Name Resolution Block: phải được bỏ qua
        for i, (t, d) in enumerate(pkts):
            u = t * 1000 + extra_ns if tsresol == 9 else t
            f.write(block(6, struct.pack(e + "IIIII", i % len(links), u >> 32, u & 0xFFFFFFFF, len(d), len(d)) + d))
    return path
T0 = 1_700_000_000_000_000
def reference_packets():
    """Hai flow có giá trị kỳ vọng tính tay trong test_extractor.py."""
    p = [(0, tcp(C, S, 1234, 80, "SYN", 1000, hdr=24)), (100, tcp(S, C, 80, 1234, "SYN+ACK", 2000, hdr=24)), (300, tcp(C, S, 1234, 80, "ACK", 1001)),
         (1300, tcp(C, S, 1234, 80, "PSH+ACK", 1001, b"x" * 100)), (6_001_300, tcp(S, C, 80, 1234, "ACK", 2002, b"y" * 200)), (6_001_500, tcp(C, S, 1234, 80, "FIN+ACK", 1001)),
         (6_001_600, tcp(S, C, 80, 1234, "ACK", 2002)),                       # sau FIN: flow 1 gói, không được xuất
         (7_000_000, udp(C, S, 5353, 53, b"q" * 30)), (7_000_400, udp(S, C, 53, 5353, b"r" * 50))]
    return [(T0 + t, d) for t, d in p]
