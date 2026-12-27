"""Một cấu trúc báo cáo dùng chung cho xem trước (JSON), PDF và CSV."""
import io
from datetime import datetime
from xml.sax.saxutils import escape
from sqlalchemy import func, select
from ..config import ROOT
from ..models import ALERT_STATUSES, SEVERITIES, Alert, Analysis, NetworkFlow as F, User
from . import analytics
from .analyses import get_analysis
from .stats import analysis_filter, dashboard, proto_name

TITLES = {"ANALYSIS": "Báo cáo phân tích", "ALERTS": "Báo cáo cảnh báo", "ATTACKS": "Báo cáo theo loại tấn công", "MODELS": "Báo cáo hiệu suất mô hình"}
NOTE = "Kết quả là dự đoán từ phân tích file offline, cần được xác minh; không đồng nghĩa sự cố đã xác nhận. Confidence chưa hiệu chỉnh và không phải mức độ nguy hiểm. Ngữ nghĩa 70 feature chưa kiểm chứng với PCAP gốc CIC-IDS2017 (UNVERIFIED)."
MNOTE = "Chỉ số đo trên tập test CIC-IDS2017, không phải độ chính xác trên mạng thực tế."
STATUS_VI = {"NEW": "Mới", "INVESTIGATING": "Đang điều tra", "RESOLVED": "Đã xử lý", "FALSE_POSITIVE": "Báo nhầm"}
dt = lambda d: d.astimezone().strftime("%d/%m/%Y %H:%M:%S") if d else "–"
num = lambda n: "–" if n is None else f"{n:,}".replace(",", ".")
pct = lambda x, k=2: "–" if x is None else f"{x * 100:.{k}f}%".replace(".", ",")
kv = lambda h, rows: {"kind": "kv", "heading": h, "rows": [[a, str(b)] for a, b in rows]}
table = lambda h, cols, rows, note=None: {"kind": "table", "heading": h, "columns": cols, "rows": [[str(c) if c is not None else "–" for c in r] for r in rows], "note": note}
bars = lambda h, items: {"kind": "bars", "heading": h, "items": [{"key": i["key"], "count": i["count"]} for i in items if i["count"]]}
text = lambda h, t: {"kind": "text", "heading": h, "text": t}

def _alert_query(ids, severity=None, label=None):
    q = select(Alert, F).join(F, F.id == Alert.flow_id).where(Alert.analysis_id.in_(ids))
    if severity: q = q.where(Alert.severity == severity)
    if label: q = q.where(Alert.label == label)
    return q
def _alert_rows(db, q, limit): return [[f"AL-{a.id}", a.analysis_id, a.severity, a.label, f.src_ip, f.dst_ip, f.dst_port, proto_name(f.protocol), STATUS_VI[a.status]] for a, f in db.execute(q.order_by(Alert.id.desc()).limit(limit))]
ACOLS = ["Mã", "Phân tích", "Mức độ", "Nhãn dự đoán", "IP nguồn", "IP đích", "Cổng đích", "Giao thức", "Trạng thái"]

def build(db, user: User, type: str, analysis_id=None, date_from=None, date_to=None, severity=None, model=None, label=None, limit=200) -> dict:
    S = []; title = TITLES[type]
    if type == "MODELS":
        ms = [m for m in analytics.models() if not model or m["name"] == model]; S.append(text("Phạm vi", MNOTE))
        S.append(table("So sánh chỉ số", ["Mô hình", "Loại bài toán", "Accuracy", "Precision", "Recall", "F1", "Balanced Acc.", "Báo nhầm", "Bỏ sót"], [[m["name"] + (" (đang triển khai)" if m["deployed"] else ""), "15 lớp" if m["task"] == "MULTICLASS" else "Bất thường nhị phân", *(pct(m["metrics"][k]) for k in ("accuracy", "precision", "recall", "f1", "balanced_accuracy")), pct(m["derived"]["false_alarm_rate"]), pct(m["derived"]["missed_attack_rate"])] for m in ms], "Precision/Recall/F1 của mô hình 15 lớp là trung bình macro; của Isolation Forest là lớp ATTACK. Hai loại không so sánh trực tiếp được."))
        for m in ms:
            if m["report"]: S.append(table(f"{m['name']} – theo lớp", ["Nhãn", "Precision", "Recall", "F1", "Số mẫu"], [[r["label"], pct(r["precision"]), pct(r["recall"]), pct(r["f1"]), num(r["support"])] for r in m["report"]["rows"]], f"Nguồn: {m['report']['source']}"))
            else: S.append(table(f"{m['name']} – tỷ lệ phát hiện theo loại", ["Nhãn", "Số mẫu", "Phát hiện", "Tỷ lệ"], [[r["label"], num(r["samples"]), num(r["detected"]), pct(r["recall"])] for r in m["detection_by_label"]]))
        return {"type": type, "title": title, "subtitle": model or "4 mô hình", "generated_at": dt(datetime.now().astimezone()), "sections": S, "note": MNOTE}
    if analysis_id: a = get_analysis(db, user, analysis_id)
    elif type == "ANALYSIS":
        from ..errors import ApiError
        raise ApiError(422, "ANALYSIS_REQUIRED", "Báo cáo phân tích cần chọn một lần phân tích.")
    ids = analysis_filter(user, analysis_id, date_from, date_to); d = dashboard(db, user, analysis_id=analysis_id, date_from=date_from, date_to=date_to); t = d["totals"]
    scope = analysis_id or (f"{dt(date_from) if date_from else 'từ đầu'} – {dt(date_to) if date_to else 'hiện tại'}")
    flt = " · ".join(f"{k}: {v}" for k, v in (("Mức độ", severity), ("Nhãn", label)) if v)
    if type == "ANALYSIS":
        s = a.summary or {}; pr = s.get("preprocessing", {}); mp = s.get("mapping", {})
        S += [kv("Thông tin", [("Mã phân tích", a.id), ("File", a.file.original_name), ("Định dạng / dung lượng", f"{a.file.format.upper()} / {num(a.file.size_bytes)} byte"), ("SHA-256", a.file.sha256), ("Mô hình", a.primary_model), ("Padding Normalization", "Bật" if a.normalize_padding else "Tắt"), ("Người thực hiện", a.owner.full_name or a.owner.username), ("Hoàn thành", dt(a.finished_at)), ("Thời gian xử lý", f"{a.elapsed_s} giây"), ("Trạng thái", a.status)]),
            kv("Kết quả", [("Tổng số gói", num(a.packet_count)), ("Gói không được hỗ trợ (bỏ qua)", num(a.packets_skipped)), ("Gói thuộc flow 1 gói (không dự đoán)", num(a.packets_not_in_flows)), ("Network flow", num(t["flows"])), ("Dự đoán bình thường", num(t["benign"])), ("Dự đoán tấn công", f"{num(t['attacks'])} ({pct(t['attack_ratio'])})"), *([("Bất thường (Isolation Forest, phân tích bản cũ)", num(a.anomaly_count))] if a.anomaly_count is not None else []), ("Cảnh báo", num(t["alerts"]))]),
            kv("Tương thích feature", [("Schema", f"{mp.get('features_mapped', '–')}/70"), ("Ngữ nghĩa", a.semantic_status), ("Flow có ô thay bằng trung vị", num(pr.get("rows_with_imputation")))])]
        if a.warnings: S.append(table("Lưu ý khi xử lý", ["Mã", "Nội dung"], [[w["code"], w["message"]] for w in a.warnings]))
    else: S.append(kv("Tổng quan", [("Phạm vi", scope), ("Bộ lọc", flt or "Không"), ("Số lần phân tích", num(t["analyses"])), ("Network flow", num(t["flows"])), ("Dự đoán tấn công", f"{num(t['attacks'])} ({pct(t['attack_ratio'])})"), ("Tổng cảnh báo trong phạm vi", num(t["alerts"]))]))
    if type in ("ANALYSIS", "ATTACKS"): S.append(bars("Phân bố loại tấn công dự đoán", d["attack_types"]))
    if type == "ATTACKS":
        q = _alert_query(ids, severity, label).subquery(); r = db.execute(select(q.c.label, q.c.severity, func.count(), func.count(func.distinct(q.c.src_ip)), func.count(func.distinct(q.c.dst_ip)), func.count(func.distinct(q.c.dst_port))).group_by(q.c.label, q.c.severity).order_by(func.count().desc())).all()
        S.append(table("Cảnh báo theo loại", ["Nhãn", "Mức độ", "Số cảnh báo", "IP nguồn khác nhau", "IP đích khác nhau", "Cổng đích khác nhau"], [[a_, b, num(c), num(e), num(f), num(g)] for a_, b, c, e, f, g in r]))
    q = _alert_query(ids, severity, label); n = db.scalar(select(func.count()).select_from(q.subquery())); sub = q.subquery()
    if type in ("ANALYSIS", "ALERTS"):
        for h, c, order in (("Cảnh báo theo mức độ", sub.c.severity, SEVERITIES), ("Cảnh báo theo trạng thái", sub.c.status, ALERT_STATUSES)):
            g = dict(db.execute(select(c, func.count()).group_by(c)).all()); S.append(bars(h, [{"key": STATUS_VI.get(k, k), "count": g.get(k, 0)} for k in order]))
        S.append(bars("Giao thức của flow", d["protocols"])); S.append(table("Danh sách cảnh báo", ACOLS, _alert_rows(db, q, limit), f"Hiển thị {min(limit, n)}/{n} cảnh báo mới nhất. Xuất CSV để có toàn bộ." if n > limit else None))
    return {"type": type, "title": title, "subtitle": scope, "generated_at": dt(datetime.now().astimezone()), "sections": S, "note": NOTE}

def csv_rows(db, user, type, **f):
    """CSV đầy đủ của báo cáo cảnh báo; các loại khác xuất từng bảng của báo cáo."""
    if type == "ALERTS":
        q = _alert_query(analysis_filter(user, f.get("analysis_id"), f.get("date_from"), f.get("date_to")), f.get("severity"), f.get("label")).order_by(Alert.id)
        old = db.scalar(select(q.order_by(None).where(Alert.anomaly_score.is_not(None)).exists()))      # chỉ dữ liệu lịch sử có Anomaly Score
        yield ACOLS[:4] + ["Mô hình", "Confidence", *(["Anomaly Score"] if old else [])] + ACOLS[4:] + ["Thời điểm phát hiện (UTC)"]
        for a, w in db.execute(q.execution_options(yield_per=1000)): yield [f"AL-{a.id}", a.analysis_id, a.severity, a.label, a.model.name, a.confidence, *([a.anomaly_score] if old else []), w.src_ip, w.dst_ip, w.dst_port, proto_name(w.protocol), STATUS_VI[a.status], a.detected_at.isoformat()]
        return
    r = build(db, user, type, **f); yield [r["title"], r["subtitle"], r["generated_at"]]
    for s in r["sections"]:
        yield []; yield [s["heading"]]
        if s["kind"] == "table": yield s["columns"]; yield from s["rows"]
        elif s["kind"] == "kv": yield from s["rows"]
        elif s["kind"] == "bars": yield from ([i["key"], i["count"]] for i in s["items"])
        else: yield [s["text"]]
    yield []; yield [r["note"]]

def pdf(r: dict, author: str) -> bytes:
    from reportlab.graphics.shapes import Drawing, Rect, String
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    A = ROOT / "backend/app/assets"
    if "DV" not in pdfmetrics.getRegisteredFontNames(): pdfmetrics.registerFont(TTFont("DV", str(A / "DejaVuSans.ttf"))); pdfmetrics.registerFont(TTFont("DVB", str(A / "DejaVuSans-Bold.ttf")))
    ink, mut, line, blue = (colors.HexColor(c) for c in ("#0F172A", "#475569", "#CBD5E1", "#2563EB")); st = lambda n, s, f="DV", c=ink, **k: ParagraphStyle(n, fontName=f, fontSize=s, leading=s * 1.4, textColor=c, **k)
    T, H, B, C, CH, N = st("t", 18, "DVB"), st("h", 11, "DVB", spaceBefore=10, spaceAfter=4), st("b", 8.5), st("c", 7, wordWrap="CJK"), st("ch", 7, "DVB"), st("n", 7.5, c=mut)
    P = lambda t, s=B: Paragraph(escape(str(t)), s); W = A4[0] - 36 * mm; E = [P("SENTINEL IDS", st("k", 8, "DVB", blue)), P(r["title"], T), P(f"{r['subtitle']} · Tạo lúc {r['generated_at']} · {author}", N), Spacer(1, 6)]
    base = [("GRID", (0, 0), (-1, -1), .4, line), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]
    for s in r["sections"]:
        h = P(s["heading"], H)
        if s["kind"] == "kv": E.append(KeepTogether([h, Table([[P(a, CH), P(b, C)] for a, b in s["rows"]], colWidths=[W * .34, W * .66], style=TableStyle(base + [("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9"))]))]))
        elif s["kind"] == "bars":
            if not s["items"]: E += [h, P("Không có dữ liệu.", N)]; continue
            mx = max(i["count"] for i in s["items"]); hh = 14 * len(s["items"]); g = Drawing(W, hh)
            for j, i in enumerate(s["items"]):
                y = hh - 14 * (j + 1) + 3; g.add(String(0, y + 1, i["key"][:32], fontName="DV", fontSize=7, fillColor=ink)); g.add(Rect(W * .32, y, max(1, W * .52 * i["count"] / mx), 8, fillColor=blue, strokeColor=None)); g.add(String(W * .32 + W * .52 * i["count"] / mx + 4, y + 1, num(i["count"]), fontName="DV", fontSize=7, fillColor=mut))
            E.append(KeepTogether([h, g]))
        elif s["kind"] == "table":
            E.append(h)
            if s["rows"]:
                ln = [max(len(str(x[i])) for x in [s["columns"], *s["rows"]]) for i in range(len(s["columns"]))]; w = [min(max(n, 6), 40) for n in ln]; E.append(Table([[P(c, CH) for c in s["columns"]]] + [[P(c, C) for c in x] for x in s["rows"]], colWidths=[W * k / sum(w) for k in w], repeatRows=1, style=TableStyle(base + [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0"))])))
            else: E.append(P("Không có dữ liệu.", N))
            if s.get("note"): E.append(P(s["note"], N))
        else: E += [h, P(s["text"])]
    E += [Spacer(1, 8), P(r["note"], N)]
    def foot(c, d): c.saveState(); c.setFont("DV", 7); c.setFillColor(mut); c.drawString(18 * mm, 10 * mm, "Sentinel IDS – phân tích offline"); c.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Trang {d.page}"); c.restoreState()
    o = io.BytesIO(); SimpleDocTemplate(o, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm, title=r["title"], author="Sentinel IDS").build(E, onFirstPage=foot, onLaterPages=foot); return o.getvalue()
