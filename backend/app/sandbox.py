"""Cách ly tiến trình đọc file không tin cậy trên Linux: Landlock (file, cổng TCP, tín hiệu), seccomp và rlimit. Chỉ dùng thư viện chuẩn.

Hai mức:
  job  – tiến trình phân tích Python: chỉ ghi vào thư mục của đúng phân tích đó và thư mục database; không mở được kết nối mạng.
  java – bộ trích xuất: chỉ đọc file đầu vào, chỉ ghi thư mục kết quả; không thấy database, không mạng, không chạy được chương trình khác.
Tiến trình tự bỏ quyền rồi mới đọc file; quyền đã bỏ không lấy lại được và áp dụng cho mọi tiến trình con.
"""
from __future__ import annotations
import ctypes, json, os, platform, socket, struct, subprocess, sys
from pathlib import Path

LINUX = sys.platform == "linux"
# --- Landlock ---
EXEC, WRITE, READ, READ_DIR, RM_DIR, RM_FILE, MK_CHAR, MK_DIR, MK_REG, MK_SOCK, MK_FIFO, MK_BLOCK, MK_SYM, REFER, TRUNC, IOCTL = (1 << i for i in range(16))
FS = (1 << 13) - 1                                  # quyền có từ ABI 1
RO, RX = READ | READ_DIR, READ | READ_DIR | EXEC
RW = READ | READ_DIR | WRITE | RM_DIR | RM_FILE | MK_DIR | MK_REG | REFER | TRUNC
FILE_ONLY = EXEC | WRITE | READ | TRUNC | IOCTL     # quyền hợp lệ khi quy tắc trỏ tới một file
SYSTEM_RX = ["/usr", "/lib", "/lib64", "/bin", "/opt/java"]
SYSTEM_RO = ["/etc/localtime", "/etc/timezone", "/etc/ld.so.cache", "/etc/nsswitch.conf", "/etc/java-8-openjdk", "/proc", "/sys/fs/cgroup", "/sys/devices/system/cpu", "/dev/urandom", "/dev/random"]
# --- seccomp: các lời gọi bị từ chối (EPERM). Số hiệu của x86_64. ---
DENY = {"socket": 41, "connect": 42, "bind": 49, "listen": 50, "ptrace": 101, "chroot": 161, "pivot_root": 155, "mount": 165, "umount2": 166, "swapon": 167, "swapoff": 168, "reboot": 169, "init_module": 175, "delete_module": 176, "iopl": 172, "ioperm": 173, "acct": 163,
    "kexec_load": 246, "add_key": 248, "request_key": 249, "keyctl": 250, "unshare": 272, "perf_event_open": 298, "open_by_handle_at": 304, "setns": 308, "process_vm_readv": 310, "process_vm_writev": 311, "finit_module": 313, "kexec_file_load": 320, "bpf": 321, "userfaultfd": 323,
    "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427, "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "pidfd_getfd": 438, "mount_setattr": 442}
CLONE, CLONE3, NEW_NAMESPACES = 56, 435, 0x7E020000

class SandboxError(RuntimeError): pass
def _libc(): return ctypes.CDLL(None, use_errno=True)
def _sys(nr: int, *a) -> int:
    f = _libc().syscall; f.restype = ctypes.c_long; r = f(ctypes.c_long(nr), *(ctypes.c_long(x) if isinstance(x, int) else x for x in a))
    if r < 0: raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return r

def landlock_abi() -> int:
    if not LINUX: return 0
    try: return _sys(444, None, 0, 1)
    except OSError: return 0

def _landlock(abi: int, rules: list[tuple[str, int]]):
    have = FS | (REFER if abi >= 2 else 0) | (TRUNC if abi >= 3 else 0) | (IOCTL if abi >= 5 else 0)
    attr = struct.pack("QQQ", have, 3 if abi >= 4 else 0, 3 if abi >= 6 else 0)[:8 if abi < 4 else 16 if abi < 6 else 24]
    fd = _sys(444, attr, len(attr), 0)
    try:
        for p, access in rules:
            try: h = os.open(p, os.O_PATH | os.O_CLOEXEC)
            except FileNotFoundError: continue
            try: _sys(445, fd, 1, struct.pack("=Qi", access & have & (~0 if os.path.isdir(p) else FILE_ONLY), h), 0)
            finally: os.close(h)
        _sys(446, fd, 0)
    finally: os.close(fd)

def _filter() -> bytes:
    """Chương trình BPF: sai kiến trúc thì kết thúc; lời gọi trong DENY trả EPERM; clone tạo namespace trả EPERM; clone3 trả ENOSYS để glibc dùng clone."""
    LD, JEQ, JGE, JSET, RET = 0x20, 0x15, 0x35, 0x45, 0x06; EPERM, ENOSYS, ALLOW, KILL = 0x00050001, 0x00050026, 0x7FFF0000, 0x80000000
    nrs = list(DENY.values()); n = len(nrs); i = [(LD, 0, 0, 4), (JEQ, 1, 0, 0xC000003E), (RET, 0, 0, KILL), (LD, 0, 0, 0), (JGE, 0, 1, 0x40000000), (RET, 0, 0, EPERM)]
    for k, nr in enumerate(nrs): i.append((JEQ, n - k + 6, 0, nr))      # nhảy tới lệnh RET EPERM cuối cùng
    i += [(JEQ, 0, 1, CLONE3), (RET, 0, 0, ENOSYS), (JEQ, 0, 3, CLONE), (LD, 0, 0, 16), (JSET, 0, 1, NEW_NAMESPACES), (RET, 0, 0, EPERM), (RET, 0, 0, ALLOW), (RET, 0, 0, EPERM)]
    return b"".join(struct.pack("HBBI", *x) for x in i)

def _seccomp():
    code = _filter(); buf = ctypes.create_string_buffer(code, len(code)); prog = struct.pack("HxxxxxxP", len(code) // 8, ctypes.addressof(buf))
    _sys(317, 1, 0, prog)

def restrict(rules: list[tuple[str, int]], *, max_file_mb: int = 8192, max_open: int = 1024):
    """Áp dụng cho tiến trình hiện tại. Phải gọi trước khi tạo luồng: Landlock chỉ có hiệu lực với luồng gọi và các luồng, tiến trình sinh ra sau đó."""
    if not LINUX or platform.machine() != "x86_64": raise SandboxError("Chỉ hỗ trợ Linux x86_64.")
    abi = landlock_abi()
    if abi < 1: raise SandboxError("Nhân Linux không bật Landlock.")
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); resource.setrlimit(resource.RLIMIT_FSIZE, (max_file_mb << 20,) * 2); resource.setrlimit(resource.RLIMIT_NOFILE, (max_open,) * 2)
    if _libc().prctl(38, 1, 0, 0, 0): raise SandboxError("Không đặt được no_new_privs.")
    _landlock(abi, rules); _seccomp()

def python_rules(app: Path) -> list[tuple[str, int]]: return [*((p, RX) for p in SYSTEM_RX), *((p, RO) for p in SYSTEM_RO), ("/dev/null", READ | WRITE), (str(app), RX)]
def java_rules(pcap: str, out_dir: str, jars: list[str]) -> list[tuple[str, int]]:
    # Chỉ được thực thi Java và bộ nạp thư viện động; các phần khác của hệ thống chỉ đọc.
    return [("/usr/lib", RO), ("/lib", RO), ("/lib64", RO), ("/lib64/ld-linux-x86-64.so.2", READ | EXEC), ("/opt/java", RX), *((p, RO) for p in SYSTEM_RO), ("/dev/null", READ | WRITE), *((j, READ) for j in jars), (pcap, READ), (out_dir, RW)]

def java_exec(argv: list[str], java: str):
    """Thay cho lệnh java: nhận đúng các tham số mà poc/services/cicflowmeter_service.py tạo ra, bỏ quyền rồi chạy java thật."""
    i = argv.index("poc.Extract"); pcap, out = argv[i + 1], argv[i + 2]; cp = argv[argv.index("-cp") + 1].split(os.pathsep)
    restrict(java_rules(pcap, os.path.dirname(out), cp), max_open=256); os.execv(java, [java, "-XX:-UsePerfData", *argv])

# --- Tự kiểm tra: thử làm những việc bị cấm ngay trong môi trường thật ---
def probe(secret: str, outside: str, allowed: str, parent: int) -> dict:
    def blocked(f):
        try: f(); return False
        except (PermissionError, ProcessLookupError): return True
    def kill_parent():
        os.kill(parent, 0)
    return {"network": blocked(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()), "read_database": blocked(lambda: open(secret, "rb").close()), "write_outside": blocked(lambda: open(outside, "wb").close()), "parent_environment": blocked(lambda: open(f"/proc/{parent}/environ", "rb").read()),
        "run_program": blocked(lambda: os.execv("/bin/sh", ["sh", "-c", "exit 0"])), "write_allowed": not blocked(lambda: open(allowed, "wb").close()), "signal_parent": blocked(kill_parent) if landlock_abi() >= 6 else None}

_status: dict | None = None
def status() -> dict:
    """Chạy tự kiểm tra một lần cho mỗi lần khởi động. enforced chỉ True khi mọi phép thử bắt buộc đều bị chặn thật."""
    global _status
    if _status is None:
        from .config import get_settings
        s = get_settings().storage; w = s / "analyses" / ".probe"; w.mkdir(parents=True, exist_ok=True); canary = s / "uploads" / ".canary"; canary.write_bytes(b"x")
        try:
            r = subprocess.run([sys.executable, "-I", __file__, "probe", str(canary), str(s / "uploads" / ".escape"), str(w / "ok"), str(os.getpid())], capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"} if LINUX else None)
            _status = json.loads(r.stdout) if r.returncode == 0 else {"enforced": False, "error": (r.stderr.strip().splitlines() or ["?"])[-1][:200]}
        except (OSError, ValueError, subprocess.TimeoutExpired) as e: _status = {"enforced": False, "error": type(e).__name__}
        finally:
            for p in (canary, s / "uploads" / ".escape", w / "ok"): p.unlink(missing_ok=True)
    return _status

def uploads_open() -> bool:
    """File tùy ý chỉ được nhận khi không yêu cầu cách ly (máy cá nhân) hoặc cách ly đã được chứng minh có hiệu lực."""
    from .config import get_settings
    return get_settings().sandbox == "off" or status()["enforced"]

def child_env() -> dict[str, str]:
    """Biến môi trường cho tiến trình phân tích: chỉ những gì cần, không có biến của nền tảng Cloud."""
    keep = ("PATH", "LANG", "LC_ALL", "HOME", "TZ", "PYTHONPATH", "IDS_JAVA", "SENTINEL_STORAGE_DIR", "SENTINEL_DATABASE_URL", "SENTINEL_SANDBOX")
    return {**{k: os.environ[k] for k in keep if k in os.environ}, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8", "OPENBLAS_NUM_THREADS": "2", "OMP_NUM_THREADS": "2"}

if __name__ == "__main__":
    if sys.argv[1] == "probe":
        _, _, secret, outside, allowed, parent = sys.argv
        restrict(java_rules("/nonexistent", os.path.dirname(allowed), []))
        c = probe(secret, outside, allowed, int(parent)); print(json.dumps({"enforced": all(v is not False for v in c.values()), "landlock_abi": landlock_abi(), "seccomp": True, "checks": c}))
