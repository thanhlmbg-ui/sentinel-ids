"""Xuất CSV theo dòng chảy, chống CSV Formula Injection."""
import csv, io, re
from collections.abc import Iterable, Iterator
_NUM = re.compile(r"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$|[+-]?(inf|infinity|nan)$", re.I)

def safe_cell(v):
    """Ô bắt đầu bằng = + - @ tab CR có thể bị Excel hiểu là công thức: thêm dấu nháy đơn, trừ khi là số thật."""
    if isinstance(v, str) and v and (v[0] in "=+-@\t\r\n" or v.lstrip()[:1] in ("=", "+", "-", "@")) and not _NUM.match(v): return "'" + v
    return "" if v is None else v

def csv_stream(rows: Iterable, bom=True) -> Iterator[bytes]:
    b = io.StringIO(); w = csv.writer(b); 
    if bom: b.write("\ufeff")
    for i, r in enumerate(rows):
        w.writerow([safe_cell(v) for v in r])
        if i % 500 == 0: yield b.getvalue().encode(); b.seek(0); b.truncate()
    yield b.getvalue().encode()

def file_rows(path):
    with open(path, encoding="utf-8", errors="replace", newline="") as f: yield from csv.reader(f)
