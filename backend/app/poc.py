"""Cầu nối tới các service đã kiểm thử trong poc/ (dùng lại nguyên trạng)."""
import sys, threading
from .config import ROOT
from .models import DEPLOYED_MODEL
POC = ROOT / "poc"
if str(POC) not in sys.path: sys.path.insert(0, str(POC))
from services import alert_service, cicflowmeter_service, feature_mapper, file_validator, pcap_converter, preprocessing_service  # noqa: E402,F401
from services.errors import PipelineError  # noqa: E402,F401
EXTRACTOR_VERSION = "CICFlowMeter a26aae2 (2018-04-03) + PcapSource"
_lock, _model = threading.Lock(), None
def deployed_model():
    """ModelService của Random Forest, nạp một lần cho mỗi tiến trình phân tích. Kéo theo scikit-learn nên không gọi trong tiến trình API."""
    global _model
    with _lock:
        if _model is None:
            from services.prediction_service import ModelService
            _model = ModelService(DEPLOYED_MODEL)
        return _model
