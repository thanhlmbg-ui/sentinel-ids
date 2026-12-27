from typing import Annotated
from fastapi import Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, literal, select
from sqlalchemy.orm import Session
from ..db import get_db
from ..errors import ApiError
from ..models import Analysis, ModelEntry, ModelRun, Prediction, ProcessingJob, User
from ..schemas import AnalysisOut, JobOut, PredictionOut, UserOut
from ..security import admin_user, approved_user, current_user
DB = Annotated[Session, Depends(get_db)]; Me = Annotated[User, Depends(current_user)]; Approved = Annotated[User, Depends(approved_user)]; Admin = Annotated[User, Depends(admin_user)]
class Paging(BaseModel): page: int = Query(1, ge=1, le=1_000_000); page_size: int = Query(25, ge=1, le=200)
P = Annotated[Paging, Depends()]
def paginate(db: Session, q, p: Paging, order, scalars=True):
    total = db.scalar(select(func.count()).select_from(q.order_by(None).with_only_columns(literal(1), maintain_column_froms=True).subquery()))
    r = db.execute(q.order_by(*order).offset((p.page - 1) * p.page_size).limit(p.page_size)); return (r.scalars().all() if scalars else r.all()), total
page = lambda items, total, p: {"items": items, "total": total, "page": p.page, "page_size": p.page_size}
def sorting(sort: str, allowed: dict, tie):
    k = sort.lstrip("-")
    if k not in allowed: raise ApiError(422, "INVALID_SORT", f"Không sắp xếp được theo '{k[:40]}'.", {"allowed": sorted(allowed)})
    c = allowed[k]; return (c.desc(), tie.desc()) if sort.startswith("-") else (c.asc(), tie.asc())
def contains(col, s: str): return col.like("%" + s.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%", escape="\\")
def check_email(db: Session, email: str | None, uid: int | None = None) -> str | None:
    email = email.strip().lower() if email else None
    if email and db.scalar(select(User.id).where(func.lower(User.email) == email, User.id != (uid or 0))): raise ApiError(409, "EMAIL_TAKEN", "Email đã được dùng cho tài khoản khác.", {"field": "email"})
    return email
def user_out(u: User) -> UserOut: return UserOut(**{k: getattr(u, k) for k in UserOut.model_fields if k != "role"}, role=u.role.name)
def last_job(db: Session, aid: str): return db.scalar(select(ProcessingJob).where(ProcessingJob.analysis_id == aid).order_by(ProcessingJob.attempt.desc()).limit(1))
def analysis_dict(a: Analysis, job=None) -> dict: return {**{k: getattr(a, k) for k in AnalysisOut.model_fields if k not in ("owner", "job")}, "owner": a.owner.username, "job": JobOut.model_validate(job) if job else None}
def predictions_for(db: Session, flow_ids: list[int]) -> dict[int, list[PredictionOut]]:
    out = {i: [] for i in flow_ids}; rank = {"PRIMARY": 0, "SUPPLEMENTARY": 1, "COMPARISON": 2}
    for p, role, name in db.execute(select(Prediction, ModelRun.role, ModelEntry.name).join(ModelRun, ModelRun.id == Prediction.run_id).join(ModelEntry, ModelEntry.id == ModelRun.model_id).where(Prediction.flow_id.in_(flow_ids))): out[p.flow_id].append(PredictionOut(model=name, role=role, label=p.label, confidence=p.confidence, anomaly_score=p.anomaly_score))
    for v in out.values(): v.sort(key=lambda x: rank[x.role])
    return out
