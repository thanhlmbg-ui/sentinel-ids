"""Tiến trình con chạy đúng một job: python -m app.job_runner <job_id> <limits JSON>. Tự thoát nếu tiến trình API chết."""
import json, os, sys, threading, time
import psutil

def watch_parent():
    me = psutil.Process(); parent = me.parent()
    while parent and parent.is_running(): time.sleep(1)
    for c in me.children(recursive=True):
        try: c.kill()
        except psutil.Error: pass
    os._exit(9)

def main() -> int:
    lim = json.loads(sys.argv[2]); box = lim.pop("sandbox", None)
    if box:                                      # trước khi tạo luồng và trước khi đọc file
        from . import sandbox
        from .config import ROOT
        sandbox.restrict([*sandbox.python_rules(ROOT), *((p, sandbox.READ) for p in box["read"]), *((p, sandbox.RW) for p in box["write"])])
    if hasattr(os, "nice"): os.nice(5)
    threading.Thread(target=watch_parent, daemon=True).start()
    from .pipeline import PipelineError, Run, poc
    def preload():                               # nạp scikit-learn và Random Forest song song với bước trích xuất
        try: poc.deployed_model()
        except Exception: pass                   # lỗi thật sẽ được báo lại ở giai đoạn PREDICTING
    threading.Thread(target=preload, daemon=True).start()
    r = Run(int(sys.argv[1]))
    try: r.execute(lim); return 0
    except PipelineError as e: r.fail(e.code, e.message, e.details); return 0
    except MemoryError: r.fail("OUT_OF_MEMORY", "Không đủ bộ nhớ để xử lý file."); return 0
    except Exception as e:                       # chi tiết kỹ thuật chỉ ghi ra stderr của máy chủ, không trả cho người dùng
        import traceback; traceback.print_exc(); r.fail("INTERNAL_ERROR", f"Lỗi nội bộ ({type(e).__name__})."); return 0
if __name__ == "__main__": sys.exit(main())
