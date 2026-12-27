"""File đầu vào cho E2E (tổng hợp hoặc lấy từ poc/samples)."""
import sys
from pathlib import Path
R = Path(__file__).resolve().parents[2]; sys.path[:0] = [str(R / "poc/tests")]
import capture_factory as cf, pandas as pd
o = Path(sys.argv[1]) / "e2e"; o.mkdir(); X = cf.reference_packets()
cf.pcapng(o / "small.pcapng", X); (o / "empty.pcap").write_bytes(b""); (o / "wrong.pcap").write_bytes(b"MZ\x90\0" + b"\0" * 300); (o / "corrupt.pcap").write_bytes(cf.pcap(o / "g.pcap", X).read_bytes()[:15]); cf.pcap(o / "noflow.pcap", X[:1])
d = pd.read_csv(R / "poc/samples/cicids2017_ddos_sample.csv", nrows=300); d.to_csv(o / "good.csv", index=False); d.drop(columns=[" Flow Duration"]).to_csv(o / "missing.csv", index=False)
b = d.astype(object); b.iloc[0, 14] = "Infinity"; b.iloc[1, 14] = "NaN"; b.to_csv(o / "nan_inf.csv", index=False)
cf.pcap(o / "big.pcap", [(cf.T0 + i * 50, p) for i, p in enumerate(q for k in range(20000) for q in (cf.tcp(f"10.{k >> 8}.{k & 255}.1", cf.S, 1000 + k, 80, "SYN", 100), cf.tcp(cf.S, f"10.{k >> 8}.{k & 255}.1", 80, 1000 + k, "ACK", 100)))])
