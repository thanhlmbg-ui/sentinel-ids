from datetime import datetime
from fastapi import APIRouter, Query, Request
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import contains_eager
from ..db import now
from ..errors import ApiError, not_found
from ..models import ALERT_STATUSES, SEVERITIES, Alert, AlertNote, AlertStatusHistory, Analysis, NetworkFlow as F, User
from ..schemas import AlertBulk, AlertDetail, AlertOut, AlertStatus, AlertUpdate, FlowOut, HistoryOut, NoteOut, Page, Severity
from ..security import audit
from ..services.analyses import get_analysis, scope_ids
from .common import DB, P, Me, contains, page, paginate, sorting
from .data import IP, Label, Proto, flow_detail
router = APIRouter(prefix="/alerts", tags=["alerts"])
RANK = case({s: 4 - i for i, s in enumerate(SEVERITIES)}, value=Alert.severity); SORT = {"id": Alert.id, "detected_at": Alert.detected_at, "severity": RANK, "label": Alert.label, "status": Alert.status, "confidence": Alert.confidence, "src_ip": F.src_ip, "dst_ip": F.dst_ip, "dst_port": F.dst_port}
VERIFY = ["Đối chiếu cảnh báo với log của máy chủ, tường lửa hoặc dịch vụ liên quan trong cùng khoảng thời gian.", "Mở PCAP gốc trong Wireshark và lọc theo IP, cổng của flow để xem nội dung kết nối thật."]
G = {"DOS": ["Kiểm tra tải CPU, số kết nối và thời gian phản hồi của dịch vụ đích.", "Nếu xác nhận: áp dụng giới hạn tốc độ/kết nối và timeout tại máy chủ web hoặc reverse proxy."], "DDOS": ["Kiểm tra số IP nguồn cùng gửi tới một đích và lưu lượng tổng.", "Nếu xác nhận: phối hợp nhà cung cấp mạng để lọc lưu lượng thượng nguồn."],
    "PATATOR": ["Kiểm tra log đăng nhập FTP/SSH: số lần thất bại và có lần nào thành công không.", "Nếu xác nhận: đổi mật khẩu bị ảnh hưởng, bật khóa đăng nhập và xác thực khóa/MFA."], "WEB ATTACK": ["Xem log truy cập web: URL, tham số và mã phản hồi.", "Nếu xác nhận: vá điểm yếu, kiểm tra đầu vào và cân nhắc WAF."],
    "PORTSCAN": ["Kiểm tra IP nguồn có phải công cụ quét được phép trong mạng không.", "Rà soát các cổng đang mở và đóng dịch vụ không cần thiết."], "BOT": ["Kiểm tra máy nguồn bằng phần mềm chống mã độc và xem tiến trình đang kết nối ra ngoài.", "Nếu xác nhận: cách ly máy theo quy trình ứng phó sự cố."],
    "HEARTBLEED": ["Kiểm tra phiên bản OpenSSL của dịch vụ đích (1.0.1 đến 1.0.1f bị ảnh hưởng).", "Nếu xác nhận: nâng cấp OpenSSL, thay khóa riêng và chứng chỉ."], "INFILTRATION": ["Kiểm tra máy đích có tiến trình, tài khoản hoặc kết nối ra ngoài lạ không.", "Nếu xác nhận: cách ly máy và bảo toàn chứng cứ."],
    "ANOMALY": ["Tín hiệu này chỉ cho biết flow khác thường, không chỉ ra loại tấn công.", "So sánh với hoạt động bình thường của máy nguồn trước khi kết luận."]}
def guidance(l: str): return VERIFY + next((v for k, v in sorted(G.items(), key=lambda x: -len(x[0])) if k in l), [])

def alert_query(ids, ip=None, label=None, protocol=None, severity=None, status=None, type=None, date_from=None, date_to=None):
    q = select(Alert).join(F, F.id == Alert.flow_id).options(contains_eager(Alert.flow)).where(Alert.analysis_id.in_(ids))
    if ip: q = q.where(or_(contains(F.src_ip, ip), contains(F.dst_ip, ip)))
    for c, v in ((Alert.label, label), (F.protocol, protocol), (Alert.severity, severity), (Alert.status, status), (Alert.type, type)):
        if v is not None: q = q.where(c == v)
    if date_from: q = q.where(Alert.detected_at >= date_from)
    if date_to: q = q.where(Alert.detected_at <= date_to)
    return q
def out(a: Alert) -> dict: return {**{k: getattr(a, k) for k in AlertOut.model_fields if k not in ("model", "flow")}, "model": a.model.name, "flow": FlowOut.model_validate(a.flow)}

@router.get("")
def list_alerts(db: DB, me: Me, p: P, analysis_id: str | None = None, ip: IP = None, label: Label = None, protocol: Proto = None, severity: Severity | None = None, status: AlertStatus | None = None, type: str | None = None, date_from: datetime | None = None, date_to: datetime | None = None, sort: str = "-severity") -> Page[AlertOut]:
    r, n = paginate(db, alert_query(scope_ids(me, analysis_id), ip, label, protocol, severity, status, type, date_from, date_to), p, sorting(sort, SORT, Alert.id)); return page([AlertOut(**out(a)) for a in r], n, p)

@router.get("/summary")
def summary(db: DB, me: Me, analysis_id: str | None = None) -> dict:
    ids = scope_ids(me, analysis_id); g = lambda c: dict(db.execute(select(c, func.count()).where(Alert.analysis_id.in_(ids)).group_by(c)).all()); s, t = g(Alert.severity), g(Alert.status)
    return {"severity": {k: s.get(k, 0) for k in SEVERITIES}, "status": {k: t.get(k, 0) for k in ALERT_STATUSES}, "labels": g(Alert.label)}

def get(db, me, aid) -> Alert:
    a = db.get(Alert, aid)
    if not a: raise not_found("Cảnh báo")
    get_analysis(db, me, a.analysis_id); return a
def detail(db, me, a) -> AlertDetail:
    un = lambda u: u.username if u else "(đã xóa)"; ack = db.get(User, a.acknowledged_by) if a.acknowledged_by else None
    return AlertDetail(**out(a), acknowledged_by=ack.username if ack else None, flow_detail=flow_detail(db, me, a.flow), guidance=guidance(a.label), notes=[NoteOut(id=x.id, user=un(x.user), body=x.body, created_at=x.created_at) for x in db.scalars(select(AlertNote).where(AlertNote.alert_id == a.id).order_by(AlertNote.id))],
        history=[HistoryOut(id=x.id, user=un(x.user), old_status=x.old_status, new_status=x.new_status, created_at=x.created_at) for x in db.scalars(select(AlertStatusHistory).where(AlertStatusHistory.alert_id == a.id).order_by(AlertStatusHistory.id))])
def set_status(db, me, a: Alert, st: str) -> bool:
    if a.status == st: return False
    db.add(AlertStatusHistory(alert_id=a.id, user_id=me.id, old_status=a.status, new_status=st)); a.status = st
    if not a.acknowledged_at and st != "NEW": a.acknowledged_at, a.acknowledged_by = now(), me.id
    return True

@router.get("/{aid}")
def one(aid: int, db: DB, me: Me) -> AlertDetail: return detail(db, me, get(db, me, aid))
@router.patch("/{aid}")
def update(aid: int, b: AlertUpdate, request: Request, db: DB, me: Me) -> AlertDetail:
    a = get(db, me, aid)
    if b.status is None and b.note is None: raise ApiError(422, "NOTHING_TO_UPDATE", "Cần trạng thái mới hoặc ghi chú.")
    if b.note: db.add(AlertNote(alert_id=a.id, user_id=me.id, body=b.note))
    if b.status: set_status(db, me, a, b.status)
    a.updated_at = now(); audit(db, request, me, "ALERT_UPDATED", ("alert", aid), status=b.status, note=bool(b.note)); db.commit(); return detail(db, me, a)
@router.post("/bulk-status")
def bulk(b: AlertBulk, request: Request, db: DB, me: Me) -> dict:
    r = db.scalars(select(Alert).where(Alert.id.in_(b.ids), Alert.analysis_id.in_(scope_ids(me)))).all()
    if len(r) != len(set(b.ids)): raise not_found("Một hoặc nhiều cảnh báo")
    n = sum(set_status(db, me, a, b.status) for a in r); audit(db, request, me, "ALERTS_BULK_UPDATED", None, count=n, status=b.status); db.commit(); return {"updated": n}
