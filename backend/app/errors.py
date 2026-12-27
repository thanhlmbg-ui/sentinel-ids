class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: dict | None = None, headers: dict | None = None):
        super().__init__(message); self.status, self.code, self.message, self.details, self.headers = status, code, message, details or {}, headers
not_found = lambda what="Dữ liệu": ApiError(404, "NOT_FOUND", f"{what} không tồn tại hoặc bạn không có quyền xem.")
