"""Test 02, 03, 05 (phần không cần PCAP tham chiếu): trích xuất, PCAPNG, giá trị tính tay."""
import json, math
from pathlib import Path
import numpy as np, pandas as pd, pytest
import capture_factory as cf
from services import pcap_converter, cicflowmeter_service as cfm, feature_mapper, file_validator
from services.errors import PipelineError

def flows(path, tmp):
    out, st = cfm.extract(path, tmp); d = pd.read_csv(out); a, b, _ = feature_mapper.map_features(d); return a, b, st

def test_hand_computed_values(tmp_path):
    x, m, st = flows(cf.pcap(tmp_path / "a.pcap", cf.reference_packets()), tmp_path)
    assert len(x) == 2 and st["packets_not_in_flows"] == 1
    a = x.iloc[0]; n = 6; L = [2, 2, 2, 6, 100, 200, 6]      # gói đầu tính 2 lần; padding: SYN hdr24 -> 2, ACK hdr20 -> 6
    exp = {"Destination Port": 80, "Flow Duration": 6001500, "Total Fwd Packets": 4, "Total Backward Packets": 2, "Total Length of Fwd Packets": 114, "Total Length of Bwd Packets": 202,
        "Fwd Packet Length Max": 100, "Fwd Packet Length Min": 2, "Fwd Packet Length Mean": 28.5, "Fwd Packet Length Std": np.std([2, 6, 100, 6], ddof=1), "Bwd Packet Length Max": 200, "Bwd Packet Length Min": 2, "Bwd Packet Length Mean": 101, "Bwd Packet Length Std": np.std([2, 200], ddof=1),
        "Flow Bytes/s": 316 / 6.0015, "Flow Packets/s": 6 / 6.0015, "Flow IAT Mean": 1200300, "Flow IAT Std": np.std([100, 200, 1000, 6000000, 200], ddof=1), "Flow IAT Max": 6000000, "Flow IAT Min": 100,
        "Fwd IAT Total": 6001500, "Fwd IAT Mean": 2000500, "Fwd IAT Std": np.std([300, 1000, 6000200], ddof=1), "Fwd IAT Max": 6000200, "Fwd IAT Min": 300, "Bwd IAT Total": 6001200, "Bwd IAT Mean": 6001200, "Bwd IAT Std": 0, "Bwd IAT Max": 6001200, "Bwd IAT Min": 6001200,
        "Fwd PSH Flags": 0, "Fwd URG Flags": 0, "Fwd Header Length": 84, "Bwd Header Length": 44, "Fwd Packets/s": 4 / 6.0015, "Bwd Packets/s": 2 / 6.0015, "Min Packet Length": 2, "Max Packet Length": 200, "Packet Length Mean": np.mean(L), "Packet Length Std": np.std(L, ddof=1), "Packet Length Variance": np.var(L, ddof=1),
        "FIN Flag Count": 0, "SYN Flag Count": 0, "RST Flag Count": 0, "PSH Flag Count": 1, "ACK Flag Count": 0, "URG Flag Count": 0, "CWE Flag Count": 0, "ECE Flag Count": 0,   # SYN thật nằm ở cột "PSH"
        "Down/Up Ratio": 0, "Average Packet Size": sum(L) / n, "Avg Fwd Segment Size": 28.5, "Avg Bwd Segment Size": 101, "Fwd Header Length.1": 84, "Subflow Fwd Packets": 4, "Subflow Fwd Bytes": 114, "Subflow Bwd Packets": 2, "Subflow Bwd Bytes": 202,
        "Init_Win_bytes_forward": 1000, "Init_Win_bytes_backward": 2002, "act_data_pkt_fwd": 3, "min_seg_size_forward": 20, "Active Mean": 1300, "Active Std": 0, "Active Max": 1300, "Active Min": 1300, "Idle Mean": 6000000, "Idle Std": 0, "Idle Max": 6000000, "Idle Min": 6000000}
    assert set(exp) == set(feature_mapper.FEATURES)              # đủ 70/70 giá trị tính tay
    bad = {k: (v, a[k]) for k, v in exp.items() if not math.isclose(v, a[k], rel_tol=1e-9, abs_tol=1e-9)}
    assert not bad, bad
    assert (m.loc[0, "Source IP"], m.loc[0, "Destination IP"], m.loc[0, "Source Port"], m.loc[0, "Protocol"], m.loc[0, "Flow Start Epoch us"]) == (cf.C, cf.S, 1234, 6, cf.T0)
    u = x.iloc[1]
    assert (u["Destination Port"], u["Fwd Header Length"], u["min_seg_size_forward"], u["Init_Win_bytes_forward"], u["Init_Win_bytes_backward"], u["Total Length of Fwd Packets"]) == (53, 20, 20, -1, -1, 30)

def test_direction_follows_first_packet_and_timeout(tmp_path):
    t = cf.T0; q = lambda s, a, b, sp, dp: (t + int(s * 1e6), cf.udp(a, b, sp, dp, b"z" * 40))
    # máy có IP lớn hơn gửi trước; flow tách khi quá 120 giây kể từ gói đầu
    x, m, _ = flows(cf.pcap(tmp_path / "b.pcap", [q(0, cf.S, cf.C, 9000, 9001), q(1, cf.C, cf.S, 9001, 9000), q(120, cf.S, cf.C, 9000, 9001), q(121, cf.S, cf.C, 9000, 9001), q(122, cf.C, cf.S, 9001, 9000)]), tmp_path)
    assert list(m["Source IP"]) == [cf.S, cf.S] and list(x["Flow Duration"]) == [120_000_000, 1_000_000] and list(x["Total Fwd Packets"]) == [2, 1]

def test_flag_columns_each_flag(tmp_path):
    want = {"FIN": "URG", "RST": "FIN", "PSH": "SYN", "ACK": "ACK", "SYN": "PSH", "URG": "CWE"}
    ps = [(cf.T0 + 10 * i + j, cf.tcp(cf.C, cf.S, 2000 + i, 80, f if j == 0 else "ACK", 1)) for i, f in enumerate(want) for j in range(2)]
    x, m, _ = flows(cf.pcap(tmp_path / "f.pcap", ps), tmp_path); cols = [c for c in x if c.endswith("Flag Count")]
    got = {int(s): [c.split()[0] for c in cols if r[c] == 1] for s, (_, r) in zip(m["Source Port"], x.iterrows())}
    assert got == {2000 + i: [want[f]] for i, f in enumerate(want)}

def test_unsupported_protocols_are_counted(tmp_path):
    icmp = cf.eth(cf.ip4(cf.C, cf.S, 1, b"\x08\0\0\0" + b"p" * 40)); frag = cf.eth(cf.ip4(cf.C, cf.S, 17, b"d" * 40, frag=5)); v6 = cf.eth(b"\x60" + b"\0" * 60, 0x86DD)
    x, m, st = flows(cf.pcap(tmp_path / "i.pcap", [(cf.T0 + i, d) for i, d in enumerate([icmp, icmp, frag, v6, cf.eth(b"\0" * 28, 0x0806)])]), tmp_path)
    assert (st["ipv6_skipped"], st["arp_skipped"], st["ipv4_other"], st["ip_fragments"]) == (1, 1, 3, 1) and list(m["Protocol"]) == [0]

def test_x01_satisfies_dataset_identities(x01, tmp_path):
    x, m, st = flows(x01, tmp_path); d = x["Flow Duration"]; k = d > 0; n = x["Total Fwd Packets"] + x["Total Backward Packets"]
    assert st["packets_total"] == 8129 and (x["Total Fwd Packets"] >= 1).all() and (n >= 2).all() and d.max() <= 120_000_000
    assert np.allclose(x["Flow Packets/s"][k], n[k] / (d[k] / 1e6)) and np.allclose(x["Average Packet Size"], x["Packet Length Mean"] * (n + 1) / n)
    e0 = m["Flow Start Epoch us"] == 0      # gói đầu của file có timestamp 0: công thức subflow gốc trả 0, chỉ ảnh hưởng đúng flow này
    assert e0.sum() == 1 and (x["Subflow Fwd Bytes"] == x["Total Length of Fwd Packets"])[~e0].all() and (x["Fwd PSH Flags"] == x["SYN Flag Count"]).all() and (x[[c for c in x if "Flag" in c]].max() <= 1).all()

@pytest.mark.parametrize("kw", [dict(), dict(e=">"), dict(tsresol=9, extra_ns=123), dict(links=(1, 1))], ids=["le_us", "big_endian", "nanosecond", "two_interfaces"])
def test_pcapng_equals_pcap(kw, x01, tmp_path):
    pk = [(p.ts_ns // 1000, p.data) for p in file_validator.CaptureReader(x01)]; src = cf.pcapng(tmp_path / "x.pcapng", pk, **kw); before = src.read_bytes()
    dst, rep = pcap_converter.to_pcap(src, tmp_path, use_editcap=False)
    assert rep["converted"] and rep["output"]["packets"] == 8129 and rep["timestamp_precision_reduced_to_us"] == (kw.get("extra_ns", 0) > 0) and src.read_bytes() == before
    (tmp_path / "1").mkdir(); (tmp_path / "2").mkdir()
    assert cfm.extract(dst, tmp_path / "1")[0].read_bytes() == cfm.extract(x01, tmp_path / "2")[0].read_bytes()

def test_pcapng_mixed_linktype_rejected(tmp_path):
    with pytest.raises(PipelineError) as e: pcap_converter.to_pcap(cf.pcapng(tmp_path / "m.pcapng", cf.reference_packets(), links=(1, 101)), tmp_path)
    assert e.value.code == "UNSUPPORTED_LINKTYPE"

def test_conversion_loss_is_detected(tmp_path, monkeypatch):
    monkeypatch.setattr(pcap_converter, "_builtin", lambda s, d, l: cf.pcap(d, cf.reference_packets()[:-1]))
    with pytest.raises(PipelineError) as e: pcap_converter.to_pcap(cf.pcapng(tmp_path / "l.pcapng", cf.reference_packets()), tmp_path, use_editcap=False)
    assert e.value.code == "CONVERSION_LOST_DATA"

def test_padding_normalization(tmp_path):
    """Khung không padding + tùy chọn normalize == cùng lưu lượng có padding."""
    r = {}
    for pad in (True, False):
        ps = [(cf.T0, cf.tcp(cf.C, cf.S, 1, 2, "SYN", 1024, hdr=24, pad=pad)), (cf.T0 + 47, cf.tcp(cf.S, cf.C, 2, 1, "RST+ACK", 0, pad=pad))]; p = cf.pcap(tmp_path / f"{pad}.pcap", ps)
        for norm in (True, False): r[pad, norm] = pd.read_csv(cfm.extract(p, tmp_path, cfm.ExtractorLimits(normalize_padding=norm))[0])["Fwd Pkt Len Max"][0]
    assert r == {(True, True): 2, (True, False): 2, (False, True): 2, (False, False): 0}
