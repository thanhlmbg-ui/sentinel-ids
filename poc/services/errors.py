class PipelineError(Exception):
    """Lỗi có mã ổn định cho API/Frontend."""
    def __init__(self, code: str, message: str, details: dict | None = None):
        super().__init__(f"{code}: {message}"); self.code, self.message, self.details = code, message, details or {}
