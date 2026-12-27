import sys
from pathlib import Path
import pytest
POC = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(POC), str(POC / "tests")]
@pytest.fixture(scope="session")
def x01():
    p = POC / "samples/x01.pcap"
    if not p.exists(): pytest.skip("thiếu samples/x01.pcap")
    return p
