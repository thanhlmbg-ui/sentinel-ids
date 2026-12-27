"""PCAPNG -> PCAP trên BẢN SAO; ưu tiên editcap, nếu không có thì dùng bộ chuyển đổi nội bộ. Luôn đối chiếu trước/sau."""
from __future__ import annotations
import os, shutil, struct, subprocess
from pathlib import Path
from .errors import PipelineError
from .file_validator import CaptureReader, inspect_capture

ETHERNET = 1

def find_editcap() -> str | None:
    c = [os.environ.get("IDS_EDITCAP"), shutil.which("editcap")] + [str(Path(os.environ.get(v, "C:/x")) / "Wireshark/editcap.exe") for v in ("ProgramFiles", "ProgramFiles(x86)")]
    return next((x for x in c if x and Path(x).is_file()), None)

def _builtin(src: Path, dst: Path, linktype: int):
    with open(dst, "wb", buffering=1 << 20) as o:
        o.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
        for p in CaptureReader(src):
            us = p.ts_ns // 1000
            if not 0 <= us // 10**6 < 2**32: raise PipelineError("CONVERSION_FAILED", "Timestamp nằm ngoài phạm vi PCAP.")
            o.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(p.data), p.wire)); o.write(p.data)

def to_pcap(src: Path, work: Path, timeout_s: int = 300, max_packets: int = 50_000_000, use_editcap: bool = True) -> tuple[Path, dict]:
    """Trả về (đường dẫn PCAP dùng để trích xuất, báo cáo). File nguồn không bao giờ bị ghi."""
    before = inspect_capture(src, max_packets)
    if before.linktypes != [ETHERNET]:
        raise PipelineError("UNSUPPORTED_LINKTYPE", f"Chỉ hỗ trợ Ethernet (link type 1). File có: {before.linktypes}.", {"linktypes": before.linktypes})
    rep = {"input": before.as_dict(), "converted": False, "tool": None}
    if before.format == "pcap" and not before.sub_microsecond: return src, rep
    dst = work / "converted.pcap"; ec = find_editcap() if use_editcap else None
    if ec:
        try: r = subprocess.run([ec, "-F", "pcap", str(src), str(dst)], capture_output=True, timeout=timeout_s, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired: raise PipelineError("CONVERSION_TIMEOUT", "Editcap quá thời gian.")
        if r.returncode or not dst.is_file(): raise PipelineError("CONVERSION_FAILED", f"Editcap thoát với mã {r.returncode}.")
    else: _builtin(src, dst, ETHERNET)
    after = inspect_capture(dst, max_packets)
    keys = ("packets", "linktypes", "first_ts_us", "last_ts_us", "captured_bytes", "truncated_packets", "content_digest")
    diff = {k: [getattr(before, k), getattr(after, k)] for k in keys if getattr(before, k) != getattr(after, k)}
    if diff: raise PipelineError("CONVERSION_LOST_DATA", "Dữ liệu trước và sau chuyển đổi không khớp.", diff)
    rep.update(converted=True, tool="editcap" if ec else "builtin", output=after.as_dict(), timestamp_precision_reduced_to_us=before.sub_microsecond, verified_equal=list(keys))
    return dst, rep
