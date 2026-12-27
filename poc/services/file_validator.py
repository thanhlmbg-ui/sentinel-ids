"""Kiểm tra PCAP/PCAPNG/CSV theo NỘI DUNG và đọc cấu trúc gói (không ghi log payload)."""
from __future__ import annotations
import hashlib, struct
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterator, NamedTuple
from .errors import PipelineError

MAX_CAPLEN = 262144 * 4
PCAP_MAGIC = {b"\xa1\xb2\xc3\xd4": (">", 1), b"\xd4\xc3\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1000), b"\x4d\x3c\xb2\xa1": ("<", 1000)}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

class Packet(NamedTuple):
    ts_ns: int
    wire: int
    linktype: int
    data: bytes

@dataclass
class CaptureInfo:
    format: str
    packets: int = 0
    linktypes: list = field(default_factory=list)
    first_ts_us: int | None = None
    last_ts_us: int | None = None
    captured_bytes: int = 0
    truncated_packets: int = 0
    zero_timestamps: int = 0
    timestamp_backwards: int = 0
    sub_microsecond: bool = False
    truncated_tail: bool = False
    content_digest: str = ""   # SHA-256 của (ts µs, wire, linktype, dữ liệu) theo thứ tự gói
    def as_dict(self): return asdict(self)

def detect_format(path: Path) -> str:
    with open(path, "rb") as f: head = f.read(4096)
    if not head: raise PipelineError("EMPTY_FILE", "File rỗng.")
    if head[:4] in PCAP_MAGIC: return "pcap"
    if head[:4] == PCAPNG_MAGIC: return "pcapng"
    if b"\x00" not in head and b"," in head.split(b"\n", 1)[0]:
        return "csv"
    raise PipelineError("UNSUPPORTED_FORMAT", "Nội dung không phải PCAP, PCAPNG hoặc CSV (phần mở rộng không được dùng để nhận dạng).")

def validate_file(path: Path, max_bytes: int, allowed=("pcap", "pcapng", "csv")) -> dict:
    path = Path(path)
    if not path.is_file(): raise PipelineError("FILE_NOT_FOUND", "Không tìm thấy file.")
    size = path.stat().st_size
    if size == 0: raise PipelineError("EMPTY_FILE", "File rỗng.")
    if size > max_bytes: raise PipelineError("FILE_TOO_LARGE", f"File {size} byte vượt giới hạn {max_bytes} byte.", {"size": size, "limit": max_bytes})
    fmt = detect_format(path)
    if fmt not in allowed: raise PipelineError("UNSUPPORTED_FORMAT", f"Định dạng {fmt} không được phép ở đây.")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 20): h.update(b)
    return {"format": fmt, "size_bytes": size, "sha256": h.hexdigest(), "extension_mismatch": path.suffix.lower().lstrip(".") not in {"pcap": ("pcap", "cap"), "pcapng": ("pcapng", "ntar"), "csv": ("csv",)}[fmt]}

class CaptureReader:
    """Lặp qua gói của PCAP/PCAPNG. Sau khi lặp, `truncated_tail` cho biết file có bị cắt ở bản ghi cuối."""
    def __init__(self, path: Path): self.path, self.format, self.truncated_tail = Path(path), detect_format(path), False
    def __iter__(self) -> Iterator[Packet]:
        with open(self.path, "rb", buffering=1 << 20) as f:
            yield from (self._pcap(f) if self.format == "pcap" else self._pcapng(f))

    def _pcap(self, f):
        h = f.read(24)
        if len(h) < 24: raise PipelineError("CORRUPT_FILE", "Header PCAP bị cắt.")
        e, mul = PCAP_MAGIC[h[:4]]; mul = 1000 if mul == 1 else 1
        link = struct.unpack(e + "I", h[20:24])[0] & 0x0FFFFFFF; rec = struct.Struct(e + "IIII")
        while True:
            r = f.read(16)
            if not r: return
            if len(r) < 16: self.truncated_tail = True; return
            s, frac, cap, wire = rec.unpack(r)
            if cap > MAX_CAPLEN or frac * mul >= 10**9: raise PipelineError("CORRUPT_FILE", "Bản ghi gói không hợp lệ (độ dài hoặc timestamp).", {"offset": f.tell() - 16})
            d = f.read(cap)
            if len(d) < cap: self.truncated_tail = True; return
            yield Packet(s * 10**9 + frac * mul, wire, link, d)

    def _pcapng(self, f):
        e, ifs = "<", []
        while True:
            pos = f.tell(); h = f.read(8)
            if not h: return
            if len(h) < 8: self.truncated_tail = True; return
            if h[:4] == PCAPNG_MAGIC:
                bom = f.read(4)
                if bom == b"\x4d\x3c\x2b\x1a": e = "<"
                elif bom == b"\x1a\x2b\x3c\x4d": e = ">"
                else: raise PipelineError("CORRUPT_FILE", "Section Header PCAPNG không hợp lệ.")
                f.seek(-4, 1); ifs = []
            btype, blen = struct.unpack(e + "II", h)
            if blen < 12 or blen % 4 or blen > MAX_CAPLEN * 4: raise PipelineError("CORRUPT_FILE", "Độ dài block PCAPNG không hợp lệ.", {"offset": pos})
            body = f.read(blen - 8)
            if len(body) < blen - 8: self.truncated_tail = True; return
            if struct.unpack(e + "I", body[-4:])[0] != blen: raise PipelineError("CORRUPT_FILE", "Độ dài đầu/cuối block PCAPNG không khớp.", {"offset": pos})
            body = body[:-4]
            if btype == 1:
                if len(body) < 8: raise PipelineError("CORRUPT_FILE", "Interface block không hợp lệ.")
                ifs.append(self._interface(body, e))
            elif btype == 6:
                if len(body) < 20: raise PipelineError("CORRUPT_FILE", "Packet block không hợp lệ.")
                i, hi, lo, cap, wire = struct.unpack(e + "IIIII", body[:20])
                if i >= len(ifs) or cap > len(body) - 20: raise PipelineError("CORRUPT_FILE", "Packet block tham chiếu sai interface hoặc độ dài.")
                link, num, den, off = ifs[i]
                yield Packet(((hi << 32) | lo) * num // den + off * 10**9, wire, link, body[20:20 + cap])
            elif btype in (2, 3):
                raise PipelineError("UNSUPPORTED_PCAPNG_BLOCK", "PCAPNG chứa Simple/obsolete Packet Block (không có timestamp chuẩn).")

    @staticmethod
    def _interface(body, e):
        link = struct.unpack(e + "H", body[:2])[0]; num, den, off, o = 1000, 1, 0, 8
        while o + 4 <= len(body):
            code, ln = struct.unpack(e + "HH", body[o:o + 4]); v = body[o + 4:o + 4 + ln]; o += 4 + (ln + 3) // 4 * 4
            if code == 0: break
            if code == 9 and ln == 1: den = 2 ** (v[0] & 127) if v[0] & 128 else 10 ** v[0]; num = 10**9
            if code == 14 and ln == 8: off = struct.unpack(e + "q", v)[0]
        return link, num, den, off

def inspect_capture(path: Path, max_packets: int = 50_000_000) -> CaptureInfo:
    r = CaptureReader(path); i = CaptureInfo(r.format); links = set(); h = hashlib.sha256(); prev = None
    for p in r:
        us = p.ts_ns // 1000; i.packets += 1
        if i.packets > max_packets: raise PipelineError("TOO_MANY_PACKETS", f"Vượt giới hạn {max_packets} gói.")
        links.add(p.linktype); i.captured_bytes += len(p.data)
        i.truncated_packets += len(p.data) < p.wire; i.zero_timestamps += us == 0; i.sub_microsecond |= bool(p.ts_ns % 1000)
        if prev is not None and us < prev: i.timestamp_backwards += 1
        prev = us; i.first_ts_us = us if i.first_ts_us is None else min(i.first_ts_us, us); i.last_ts_us = us if i.last_ts_us is None else max(i.last_ts_us, us)
        h.update(struct.pack("<qIII", us, p.wire, p.linktype, len(p.data))); h.update(p.data)
    i.linktypes, i.truncated_tail, i.content_digest = sorted(links), r.truncated_tail, h.hexdigest()
    if i.packets == 0: raise PipelineError("NO_PACKETS", "File bắt gói không có gói tin nào đọc được.")
    return i
