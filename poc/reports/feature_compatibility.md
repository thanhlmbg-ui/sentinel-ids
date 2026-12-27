# Báo cáo tương thích 70 feature

`SCHEMA_MATCH` 70/70. `SEMANTIC_VERIFIED` 0/70: chưa có PCAP gốc CIC để đối chiếu giá trị (Test 05).
Cột "Bằng chứng" là tỷ lệ dòng trong 2.830.743 dòng CSV gốc thỏa công thức; đây là bằng chứng về **công thức**, chưa phải về giá trị.

| # | Feature mô hình | Cột a26aae2 | Đơn vị | Kiểu | Schema | Ngữ nghĩa | V4 hiện tại | Bằng chứng công thức |
|---|---|---|---|---|---|---|---|---|
| 1 | Destination Port | Dst Port | port | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 2 | Flow Duration | Flow Duration | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 100.0000%: `Flow Duration <= 120000000 us` |
| 3 | Total Fwd Packets | Tot Fwd Pkts | packets | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 4 | Total Backward Packets | Tot Bwd Pkts | packets | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 5 | Total Length of Fwd Packets | TotLen Fwd Pkts | bytes | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 6 | Total Length of Bwd Packets | TotLen Bwd Pkts | bytes | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 7 | Fwd Packet Length Max | Fwd Pkt Len Max | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 8 | Fwd Packet Length Min | Fwd Pkt Len Min | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 9 | Fwd Packet Length Mean | Fwd Pkt Len Mean | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 100.0000%: `Fwd Packet Length Mean == TotFwdBytes/n` |
| 10 | Fwd Packet Length Std | Fwd Pkt Len Std | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 11 | Bwd Packet Length Max | Bwd Pkt Len Max | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 12 | Bwd Packet Length Min | Bwd Pkt Len Min | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 13 | Bwd Packet Length Mean | Bwd Pkt Len Mean | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 14 | Bwd Packet Length Std | Bwd Pkt Len Std | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 15 | Flow Bytes/s | Flow Byts/s | bytes/s | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 99.1745%: `Flow Bytes/s == bytes/(dur/1e6)` |
| 16 | Flow Packets/s | Flow Pkts/s | packets/s | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 100.0000%: `Flow Packets/s == n/(dur/1e6)` |
| 17 | Flow IAT Mean | Flow IAT Mean | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 98.6239%: `Flow IAT Mean == dur/(n-1)` |
| 18 | Flow IAT Std | Flow IAT Std | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 19 | Flow IAT Max | Flow IAT Max | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 20 | Flow IAT Min | Flow IAT Min | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 21 | Fwd IAT Total | Fwd IAT Tot | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 22 | Fwd IAT Mean | Fwd IAT Mean | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 23 | Fwd IAT Std | Fwd IAT Std | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 24 | Fwd IAT Max | Fwd IAT Max | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 25 | Fwd IAT Min | Fwd IAT Min | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 26 | Bwd IAT Total | Bwd IAT Tot | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 27 | Bwd IAT Mean | Bwd IAT Mean | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 28 | Bwd IAT Std | Bwd IAT Std | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 29 | Bwd IAT Max | Bwd IAT Max | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 30 | Bwd IAT Min | Bwd IAT Min | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 31 | Fwd PSH Flags | Fwd PSH Flags | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 100.0000%: `Fwd PSH Flags == 'SYN Flag Count' column` |
| 32 | Fwd URG Flags | Fwd URG Flags | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 100.0000%: `Fwd URG Flags == 'CWE Flag Count' column` |
| 33 | Fwd Header Length | Fwd Header Len | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 34 | Bwd Header Length | Bwd Header Len | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 35 | Fwd Packets/s | Fwd Pkts/s | packets/s | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 100.0000%: `Fwd Packets/s == fwd/(dur/1e6)` |
| 36 | Bwd Packets/s | Bwd Pkts/s | packets/s | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 100.0000%: `Bwd Packets/s == bwd/(dur/1e6)` |
| 37 | Min Packet Length | Pkt Len Min | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 38 | Max Packet Length | Pkt Len Max | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 39 | Packet Length Mean | Pkt Len Mean | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 40 | Packet Length Std | Pkt Len Std | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 41 | Packet Length Variance | Pkt Len Var | bytes^2 | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 42 | FIN Flag Count (thật: RST của gói đầu) | FIN Flag Cnt | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 43 | SYN Flag Count (thật: PSH của gói đầu) | SYN Flag Cnt | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 100.0000%: `Fwd PSH Flags == 'SYN Flag Count' column` |
| 44 | RST Flag Count (thật: ECE của gói đầu) | RST Flag Cnt | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 45 | PSH Flag Count (thật: SYN của gói đầu) | PSH Flag Cnt | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 46 | ACK Flag Count (thật: ACK của gói đầu) | ACK Flag Cnt | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 47 | URG Flag Count (thật: FIN của gói đầu) | URG Flag Cnt | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 48 | CWE Flag Count (thật: URG của gói đầu) | CWE Flag Count | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 100.0000%: `Fwd URG Flags == 'CWE Flag Count' column` |
| 49 | ECE Flag Count (thật: CWR của gói đầu) | ECE Flag Cnt | flag of first packet (0/1) | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 50 | Down/Up Ratio | Down/Up Ratio | integer ratio | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 100.0000%: `Down/Up Ratio == floor(bwd/fwd)` |
| 51 | Average Packet Size | Pkt Size Avg | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 100.0000%: `Average Packet Size == PktLenMean*(n+1)/n` |
| 52 | Avg Fwd Segment Size | Fwd Seg Size Avg | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 100.0000%: `Avg Fwd Segment Size == Fwd Packet Length Mean` |
| 53 | Avg Bwd Segment Size | Bwd Seg Size Avg | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | 99.9978%: `Avg Bwd Segment Size == Bwd Packet Length Mean` |
| 54 | Fwd Header Length.1 | Fwd Header Len | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 100.0000%: `Fwd Header Length.1 == Fwd Header Length` |
| 55 | Subflow Fwd Packets | Subflow Fwd Pkts | packets | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 100.0000%: `Subflow Fwd Packets == Total Fwd Packets` |
| 56 | Subflow Fwd Bytes | Subflow Fwd Byts | bytes | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 100.0000%: `Subflow Fwd Bytes == Total Length of Fwd Packets` |
| 57 | Subflow Bwd Packets | Subflow Bwd Pkts | packets | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 100.0000%: `Subflow Bwd Packets == Total Backward Packets` |
| 58 | Subflow Bwd Bytes | Subflow Bwd Byts | bytes | int64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | 99.9948%: `Subflow Bwd Bytes == Total Length of Bwd Packets` |
| 59 | Init_Win_bytes_forward | Init Fwd Win Byts | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 60 | Init_Win_bytes_backward | Init Bwd Win Byts | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 61 | act_data_pkt_fwd | Fwd Act Data Pkts | packets | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 62 | min_seg_size_forward | Fwd Seg Size Min | bytes | float64 | SCHEMA_MATCH | UNVERIFIED | INCOMPATIBLE | – |
| 63 | Active Mean | Active Mean | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 64 | Active Std | Active Std | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 65 | Active Max | Active Max | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 66 | Active Min | Active Min | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 67 | Idle Mean | Idle Mean | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 68 | Idle Std | Idle Std | microseconds | float64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 69 | Idle Max | Idle Max | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
| 70 | Idle Min | Idle Min | microseconds | int64 | SCHEMA_MATCH | UNVERIFIED | UNVERIFIED | – |
