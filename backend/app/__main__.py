"""python -m app: chạy API (và website đã build) bằng cấu hình trong .env. Một tiến trình duy nhất vì worker và rate limit nằm trong bộ nhớ."""
import uvicorn
from .config import get_settings
s = get_settings()
uvicorn.run("app.main:app", host=s.host, port=s.port, workers=1, server_header=False, access_log=False)
