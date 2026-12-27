import logging
from contextlib import asynccontextmanager
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import __version__
from .api import alerts, analyses, auth, data, system, users
from .config import ROOT, get_settings
from .security import current_session
from .db import SessionLocal
from .errors import ApiError
from .schemas import ErrorBody
from .services.settings import seed
from .worker import worker
from . import sandbox
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"); log = logging.getLogger("sentinel"); cfg = get_settings()

@asynccontextmanager
async def lifespan(_: FastAPI):
    with SessionLocal() as db: seed(db)
    if cfg.sandbox != "off": s = sandbox.status(); log.info("sandbox: %s", s)
    if cfg.run_worker: worker.start()
    yield
    if worker.is_alive(): worker.shutdown()
app = FastAPI(title="Sentinel IDS API", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url="/api/openapi.json" if cfg.docs_public else None, responses={k: {"model": ErrorBody} for k in (401, 403, 404, 422)})
body = lambda c, m, d=None: {"code": c, "message": m, "details": d or {}}
@app.exception_handler(ApiError)
async def _api(_, e: ApiError): return JSONResponse(body(e.code, e.message, e.details), e.status, headers=e.headers)
@app.exception_handler(RequestValidationError)
async def _val(_, e: RequestValidationError): return JSONResponse(body("VALIDATION_ERROR", "Dữ liệu gửi lên không hợp lệ.", {"fields": [{"field": ".".join(map(str, x["loc"][1:])), "message": x["msg"]} for x in e.errors()]}), 422)
@app.exception_handler(HTTPException)
async def _http(_, e: HTTPException): return JSONResponse(body("HTTP_ERROR", str(e.detail)), e.status_code, headers=e.headers)
@app.exception_handler(IntegrityError)
async def _conflict(r: Request, e: IntegrityError): log.warning("conflict %s %s: %s", r.method, r.url.path, e.orig); return JSONResponse(body("CONFLICT", "Dữ liệu vừa được thay đổi bởi thao tác khác. Hãy tải lại rồi thử lại."), 409)
@app.exception_handler(Exception)
async def _any(r: Request, e: Exception): log.error("unhandled %s %s", r.method, r.url.path, exc_info=e); return JSONResponse(body("INTERNAL_ERROR", "Lỗi máy chủ."), 500)

@app.middleware("http")
async def headers(r: Request, call):
    x = await call(r); h = x.headers; h["X-Content-Type-Options"] = "nosniff"; h["X-Frame-Options"] = "DENY"; h["Referrer-Policy"] = "same-origin"; h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    h["Content-Security-Policy"] = "default-src 'self'; script-src 'self'" + (" 'unsafe-inline'" if r.url.path == "/api/docs" else "") + "; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    if cfg.cookie_secure: h["Strict-Transport-Security"] = "max-age=31536000"
    if r.url.path.startswith("/api/") and "cache-control" not in h: h["Cache-Control"] = "no-store"
    return x
if cfg.cors_origins: app.add_middleware(CORSMiddleware, allow_origins=cfg.cors_origins, allow_credentials=True, allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Content-Type", "X-CSRF-Token", "X-Filename"])
app.add_middleware(TrustedHostMiddleware, allowed_hosts=cfg.allowed_hosts)

api = APIRouter(prefix="/api")
for r in (auth.router, users.router, data.dash, analyses.router, analyses.jobs, data.flows, data.preds, alerts.router, system.models, system.reports, system.settings, system.health): api.include_router(r)
app.include_router(api)
app.mount("/api/static", StaticFiles(directory=ROOT / "backend/app/assets/swagger"))
if not cfg.docs_public:
    @app.get("/api/openapi.json", include_in_schema=False, dependencies=[Depends(current_session)])
    def openapi(): return app.openapi()
@app.get("/api/docs", include_in_schema=False, dependencies=[] if cfg.docs_public else [Depends(current_session)])
def docs(): return get_swagger_ui_html(openapi_url="/api/openapi.json", title="Sentinel IDS API", swagger_js_url="/api/static/swagger-ui-bundle.js", swagger_css_url="/api/static/swagger-ui.css", swagger_favicon_url="/favicon.svg")
@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def api_404(path: str): raise ApiError(404, "NOT_FOUND", "API không tồn tại.")
DIST = ROOT / "frontend/dist"
@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    """Phục vụ frontend đã build; mọi đường dẫn của SPA trả index.html."""
    f = (DIST / path).resolve()
    if path and f.is_file() and f.is_relative_to(DIST.resolve()): return FileResponse(f, headers={"Cache-Control": "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-cache"})
    if not (DIST / "index.html").is_file(): raise ApiError(503, "FRONTEND_NOT_BUILT", "Frontend chưa được build. Chạy scripts/setup.ps1.")
    return FileResponse(DIST / "index.html", headers={"Cache-Control": "no-cache"})
