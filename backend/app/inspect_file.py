"""Kiểm tra file tải lên trong tiến trình đã cách ly: python -m app.inspect_file <file> <max_mb> <max_flows>. In một dòng JSON."""
import json, sys
from pathlib import Path

def main(path: str, max_mb: str, max_flows: str):
    from . import sandbox
    from .config import ROOT
    sandbox.restrict([*sandbox.python_rules(ROOT), (path, sandbox.READ)], max_file_mb=1)
    import resource
    resource.setrlimit(resource.RLIMIT_DATA, (1 << 30,) * 2)
    from .poc import PipelineError
    from .services.analyses import inspect_local
    try: v, i = inspect_local(Path(path), int(max_mb), int(max_flows)); print(json.dumps({"v": v, "i": i}))
    except PipelineError as e: print(json.dumps({"code": e.code, "message": e.message, "details": e.details or {}}))
if __name__ == "__main__": main(*sys.argv[1:])
