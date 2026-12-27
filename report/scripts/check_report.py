"""Đối chiếu số liệu trong file Word với report/evidence, Model/, notebook và docs/.
Chạy: backend/.venv/Scripts/python.exe report/scripts/check_report.py [file.docx] [--left]
--left: liệt kê các đoạn có số chưa được phép đối chiếu nào bao phủ, để người kiểm tra đọc lại."""
import ast, csv, json, re, sys, zipfile
from math import log
from pathlib import Path
from xml.etree import ElementTree as ET
sys.stdout.reconfigure(encoding="utf-8")
R = Path(__file__).resolve().parents[2]; EV = R / "report/evidence"; args = [a for a in sys.argv[1:] if a[0] != "-"]
F = Path(args[0]) if args else R / "report/BAO_CAO_HOC_MAY_SENTINEL_IDS.docx"
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"; M = "{http://schemas.openxmlformats.org/officeDocument/2006/math}"
J = lambda n: json.loads((EV / n).read_text(encoding="utf-8", errors="replace"))
T = lambda p: (R / p).read_text(encoding="utf-8", errors="replace")
def vn(x, d=0): return f"{x:,.{d}f}".replace(",", "_").replace(".", ",").replace("_", ".")
def pct(x, d=2): return vn(100 * x, d) + "%"
def text(e): return "".join(t.text or "" for t in e.iter() if t.tag in (W + "t", M + "t")).replace("\u00a0", " ").replace("\u2061", "")
body = ET.fromstring(zipfile.ZipFile(F).read("word/document.xml")).find(W + "body"); PAR, TAB = [], []
for e in body.iter():
    if e.tag == W + "tbl": TAB.append([[" ".join(filter(None, (text(p) for p in c.iter(W + "p")))) for c in r.findall(W + "tc")] for r in e.findall(W + "tr")])
intbl = {id(p) for t in body.iter(W + "tbl") for p in t.iter(W + "p")}
PAR = [text(p) for p in body.iter(W + "p") if id(p) not in intbl]; PAR = [p for p in PAR if p.strip()]
ROW = [" | ".join(r) for t in TAB for r in t]; DOC = PAR + ROW; hit = {}; bad = []; n = 0
def c(s, src, ok=True):
    """Đoạn s (đã điền số tính từ nguồn) phải có trong báo cáo, và điều kiện ok của nguồn phải đúng."""
    global n; n += 1; f = [i for i, t in enumerate(DOC) if s in t]
    if not f or not ok: bad.append((s, src, "không có trong báo cáo" if not f else "nguồn không khớp"))
    for i in f:
        for m in re.finditer(re.escape(s), DOC[i]): hit.setdefault(i, []).append(m.span())
def nb(name): return "\n".join("".join(o.get("text", [])) + "".join(o.get("data", {}).get("text/plain", [])) for x in json.loads(T(name + ".ipynb"))["cells"] for o in x.get("outputs", []))
NB = {k: nb(k) for k in ("Data IDS", "Decision Tree", "Random Forest", "Logistic Regression")}
SRC = lambda name: "\n".join("".join(x["source"]) for x in json.loads(T(name + ".ipynb"))["cells"] if x["cell_type"] == "code")
E = J("error_analysis.json"); B = J("baseline.json"); TH = J("thresholds.json"); TWN = J("twins.json"); RF = J("rf_model_analysis.json"); IF = J("if_model_analysis.json"); DT = J("dt_depth.json"); ORI = J("rf_false_alarm_origin.json"); AUD = J("label_audit.json"); EDA = J("eda.json"); DM = J("dt_missed.json"); FL = J("files_labels.json"); HC = J("rf_high_conf_errors.json"); BO = J("bot_origin.json"); SP = J("same_split.json")
def cm(k):
    r = list(csv.reader((EV / f"cm_{k}.csv").open(encoding="utf-8"))); return r[0][1:], [[int(v) for v in x[1:]] for x in r[1:]]
L = cm("RF")[0]; CM = {k: cm(k)[1] for k in ("RF", "DT", "LR")}; idx = {l: i for i, l in enumerate(L)}
def prf(k, i): m = CM[k]; tp = m[i][i]; s = sum(x[i] for x in m); t = sum(m[i]); return (tp / s if s else 0, tp / t, 2 * tp / (s + t))
NM = dict(zip(L, ["BENIGN", "Bot", "DDoS", "DoS GoldenEye", "DoS Hulk", "DoS Slowhttptest", "DoS slowloris", "FTP-Patator", "Heartbleed", "Infiltration", "PortScan", "SSH-Patator", "Web Brute Force", "Web SQL Injection", "Web XSS"]))
ev = lambda p: next(csv.DictReader((R / p).open(encoding="utf-8")))
kv = lambda p: {r[0]: r[1] for r in csv.reader((R / p).open(encoding="utf-8"))}
rm, lm = ev("Model/Random Forest/evaluation_metrics.csv"), ev("Model/Logistic Regression/evaluation_metrics.csv"); dm, im = kv("Model/Decision Tree/evaluation_results.csv"), kv("Model/Isolation Forest/evaluation_results.csv")
N = 504473; ben, att = 419297, 85176; r, d, l = E["RF"], E["DT"], E["LR"]; fpr = lambda e: e["false_alarm"] / ben; mis = lambda e: e["missed"] / att
A = "error_analysis.json"
# --- kết quả chính ---
c(f"Random Forest đạt Macro F1 {pct(r['macro_f1'])}, bỏ sót {r['missed']} trong {vn(att)} luồng tấn công và báo nhầm {pct(fpr(r), 3)} luồng bình thường", A)
c(f"Trên tập test gồm {vn(N)} luồng mạng", A, sum(map(sum, CM["RF"])) == N)
c(f"cả {ORI['PORTSCAN']['n']} trường hợp", "rf_false_alarm_origin.json", ORI["PORTSCAN"]["benign_origin"] == {"Thursday-Infilteration": 178})
c(f"Random Forest đạt Macro F1 {pct(r['macro_f1'])}, Decision Tree {pct(d['macro_f1'])} và Logistic Regression {pct(l['macro_f1'])}. Isolation Forest đạt F1 {pct(float(im['F1-score ATTACK']))}", A)
c(f"bỏ sót {r['missed']} flow tấn công so với {d['missed']} flow của Decision Tree", A)
c(f"Accuracy {pct(r['accuracy'])} đi cùng với F1 {pct(prf('RF', 14)[2])} ở Web XSS", "cm_RF.csv")
for k, nme in (("LR", "Logistic Regression"), ("DT", "Decision Tree"), ("RF", "Random Forest")):
    e = E[k]; q = [prf(k, i) for i in range(15)]; ci = e["macro_f1_ci95"]; wf = sum(q[i][2] * sum(CM[k][i]) for i in range(15)) / N
    c(" | ".join([nme, vn(100 * e["accuracy"], 2)] + [vn(100 * sum(x[j] for x in q) / 15, 2) for j in range(3)] + [f"{vn(100 * ci[0], 2)} – {vn(100 * ci[1], 2)}", vn(100 * wf, 2)]), A, e["cm_same_as_saved"])
    t = {"LR": lm["Prediction_Time_Seconds"], "RF": rm["Prediction_Time_Seconds"], "DT": dm["Prediction Time (Seconds)"]}[k]
    c(" | ".join([nme, vn(e["false_alarm"]), pct(fpr(e), 3), vn(e["missed"]), pct(mis(e), 3), vn(e["wrong_type"]), vn(float(t), 2) + " giây"]), A + ", Model/")
for k, nme in (("luon_BENIGN", "Luôn đoán BENIGN"), ("cong_co_trong_so", "Chỉ dựa vào cổng đích")): c(f"{nme} | {vn(100 * B[k]['accuracy'], 2)} | – | – | {vn(100 * B[k]['macro_f1'], 2)}", "baseline.json")
b = B["cong_co_trong_so"]; c(f"Chỉ dựa vào cổng đích | {vn(b['false_alarm'])} | {pct(b['false_alarm'] / ben, 3)} | {b['missed']} | {pct(b['missed'] / att, 3)} | {vn(b['wrong_type'])}", "baseline.json")
for i, x in enumerate(L): c(" | ".join([NM[x], vn(sum(CM["RF"][i]))] + [vn(100 * v, 2) for v in prf("RF", i) + prf("DT", i) + prf("LR", i)[2:]]), "cm_*.csv")
c(f"Accuracy {pct(B['luon_BENIGN']['accuracy'])} nhưng Macro F1 chỉ {pct(B['luon_BENIGN']['macro_f1'])}", "baseline.json"); c(f"đạt Macro F1 {pct(b['macro_f1'])}", "baseline.json")
c(f"chín nhãn có từ 644 mẫu test trở lên đều đạt F1 từ {pct(min(prf('RF', i)[2] for i in range(15) if sum(CM['RF'][i]) >= 644))}", "cm_RF.csv", sum(sum(x) >= 644 for x in CM["RF"]) == 9)
c(f"Bot ({pct(prf('RF', 1)[2])}), Web Brute Force ({pct(prf('RF', 12)[2])}) và Web XSS ({pct(prf('RF', 14)[2])})", "cm_RF.csv")
c(f"12 nhãn có từ 100 mẫu trở lên, Macro F1 của Random Forest là {pct(r['macro_f1_ge100'])} và của Decision Tree là {pct(d['macro_f1_ge100'])}", A, r["n_ge100"] == 12)
c(f"bỏ sót {d['missed']} flow tấn công, gấp {vn(d['missed'] / r['missed'], 1)} lần Random Forest ({r['missed']} flow)", A); c(f"báo nhầm nhiều hơn {r['false_alarm'] - d['false_alarm']} flow", A)
c(f"Random Forest sai {r['errors']} flow, ít hơn {d['errors'] - r['errors']} flow so với Decision Tree. Mô hình này báo nhầm nhiều hơn {r['false_alarm'] - d['false_alarm']} lần nhưng bỏ sót ít hơn {d['missed'] - r['missed']} flow tấn công", A)
c("khoảng 200 nghìn flow mỗi giây", "Model/Random Forest", 195e3 < N / float(rm["Prediction_Time_Seconds"]) < 205e3)
lr = CM["LR"][0]; c(f"chỉ bỏ sót {l['missed']} flow tấn công nhưng gắn nhãn tấn công cho {pct(fpr(l), 3)} flow bình thường; riêng {vn(lr[1])} flow BENIGN bị đoán thành Bot và {vn(lr[11])} flow bị đoán thành SSH-Patator", "cm_LR.csv")
# --- Isolation Forest ---
c(" | ".join(vn(100 * float(im[k]), 2) for k in ("Accuracy", "Precision ATTACK", "Recall ATTACK", "F1-score ATTACK", "Balanced Accuracy", "ROC-AUC", "PR-AUC")), "Model/Isolation Forest")
c(f"báo nhầm {vn(IF['cm'][0][1])} flow", "if_model_analysis.json"); c(f"phát hiện {vn(IF['cm'][1][1])} trong {vn(att)} flow tấn công", "if_model_analysis.json")
D = {x["Actual_Label"]: float(x["Detection_Recall"]) for x in csv.DictReader((R / "Model/Isolation Forest/attack_detection_by_label.csv").open(encoding="utf-8", errors="replace"))}
c(f"{pct(D['DOS HULK'])} flow DoS Hulk và {pct(D['DDOS'])} flow DDoS, nhưng gần như không phát hiện PortScan ({pct(D['PORTSCAN'])})", "attack_detection_by_label.csv")
c(f"báo nhầm 10%, Recall chỉ tăng lên {pct(next(x['recall'] for x in IF['ops'] if x['fpr'] == .1))}", "if_model_analysis.json"); c(f"F1 cũng chỉ đạt {pct(IF['best_f1_oracle']['f1'])}", "if_model_analysis.json")
c(f"Random Forest đạt F1 {pct(r['binary_f1'])} và Decision Tree đạt {pct(d['binary_f1'])}", A); c(f"Isolation Forest phát hiện {pct(float(im['Recall ATTACK']))} số flow tấn công", "Model/Isolation Forest")
m = 32768; H = sum(1 / i for i in range(1, m)); c(f"c(m) = {vn(2 * H - 2 * (m - 1) / m, 2)}".replace(" ", " "), "công thức (2.x)") if any("c(m) = 19" in t for t in DOC) else c("19,95", "tính lại", abs(2 * H - 2 * (m - 1) / m - 19.95) < .005)
# --- McNemar ---
mc = E["mcnemar"]; x, y = mc["rf_right_dt_wrong"], mc["rf_wrong_dt_right"]; both = d["errors"] - x; right = N - both - x - y
for a in ((f"Random Forest đúng", right, x, right + x), ("Random Forest sai", y, both, y + both), ("Tổng", right + y, x + both, N)): c(f"{a[0]} | " + " | ".join(vn(v) for v in a[1:]), A)
c(vn(mc["chi2"], 2), A, abs((abs(x - y) - 1) ** 2 / (x + y) - mc["chi2"]) < 1e-6 and 6.6e-9 < mc["p"] < 6.75e-9); c(f"nhận ra {E['mcnemar_detect']['rf_only']} flow mà Decision Tree bỏ sót, còn chiều ngược lại chỉ có {E['mcnemar_detect']['dt_only']} flow", A)
# --- cây, rừng, độ quan trọng ---
cv = {q["depth"]: q for q in DT["curve"]}; bst = max(DT["curve"], key=lambda q: q["test_f1"])
c(f"độ sâu {DT['depth']} và {vn(DT['leaves'])} nút lá", "dt_depth.json"); c(f"đến {pct(cv[60]['train_f1'])}, còn điểm trên tập test đạt cao nhất {pct(bst['test_f1'])} ở độ sâu {bst['depth']} rồi giảm nhẹ còn {pct(cv[60]['test_f1'])}", "dt_depth.json")
s1 = sum(DM["single_sample_leaves"].values()); c(f"{vn(s1)} nút lá, tức {pct(s1 / DM['leaves'], 1)} số nút lá", "dt_missed.json")
t = {q["trees"]: q for q in RF["trees"]}; big = [q["macro_f1"] for k, q in t.items() if k >= 15]
c(f"mô hình sai {vn(t[1]['errors'])} mẫu. Con số này giảm nhanh còn {t[10]['errors']} ở 10 cây, rồi gần như đi ngang và còn {t[60]['errors']} ở 60 cây. Macro F1 dao động trong khoảng {pct(min(big), 1)} đến {pct(max(big), 1)}", "rf_model_analysis.json")
pm = {q["feature"]: q for q in RF["permutation"]}; dr = lambda k: 100 * (RF["base"]["macro_f1"] - pm[k]["macro_f1"])
c(f"giảm {vn(dr('Destination Port'), 1)} điểm phần trăm và số flow tấn công bị bỏ sót tăng từ 84 lên khoảng {vn(round(pm['Destination Port']['missed']))}", "rf_model_analysis.json"); c(f"Init_Win_bytes_backward (giảm {vn(dr('Init_Win_bytes_backward'), 1)} điểm) và min_seg_size_forward ({vn(dr('min_seg_size_forward'), 1)} điểm)", "rf_model_analysis.json")
top = DT["top"]; wl, wr = .70416, .29584; ig = top[0]["impurity"] - wl * top[1]["impurity"] - wr * next(q for q in top if q["path"] == "R")["impurity"]; c("0,7953", "dt_depth.json", abs(ig - .7953) < 1e-4); c(f"entropy {vn(top[1]['impurity'], 4)}; nhánh phải giữ {vn(29.584, 3)}% với entropy {vn(next(q for q in top if q['path'] == 'R')['impurity'], 4)}", "dt_depth.json")
c(f"trọng số {vn(2017889 / 15 / 1677187, 4)}", "tính lại"); c(f"trọng số {vn(2017889 / 15 / 9, 1)}", "tính lại"); c("chỉ có 1.065 tham số", "tính lại", 15 * 71 == 1065)
# --- phân tích lỗi ---
P = list(csv.DictReader((EV / "rf_confusion_pairs.csv").open(encoding="utf-8"))); c(f"chiếm {sum(sorted((int(q['n']) for q in P), reverse=True)[:9])} trong {r['errors']} lỗi", "rf_confusion_pairs.csv"); c("nhầm lẫn với nhau 144 lần", "cm_RF.csv", CM["RF"][12][14] + CM["RF"][14][12] == 144)
o = {k: ORI[k]["n"] for k in ORI}; c(f"chiếm {sum(o.values())} trong {r['false_alarm']} lần báo nhầm", "rf_false_alarm_origin.json"); c(f"Truy nguyên {sum(o.values())} trong {r['false_alarm']} lần báo nhầm", "rf_false_alarm_origin.json")
c(f"PortScan | {o['PORTSCAN']} | Cả {o['PORTSCAN']} flow đều đến từ file chiều thứ Năm; {ORI['PORTSCAN']['also_labelled_attack']} flow giống hệt", "rf_false_alarm_origin.json"); c(f"Bot | {o['BOT']} | {sum(BO['8080'].values())} flow đến cổng 8080 và đều được ghi chiều thứ Sáu", "bot_origin.json", all(k.startswith("Friday-Afternoon") for k in BO["8080"])); c(f"DoS Hulk | {o['DOS HULK']} | Tất cả đến cổng 80; {ORI['DOS HULK']['also_labelled_attack']} flow giống hệt", "rf_false_alarm_origin.json", ORI["DOS HULK"]["ports"] == {"80": 132})
sc = {k: v["benign_same_as_portscan"] for k, v in AUD.items()}; c(f"có {sum(sc.values())} flow BENIGN giống hệt một flow PortScan", "label_audit.json", sum(v > 0 for v in sc.values()) == 1); c(f"tìm thấy {sum(sc.values())} flow mang nhãn BENIGN", "label_audit.json")
c(f"xuất hiện {sum(v['p8080_33_bot'] for v in AUD.values())} lần với nhãn Bot vào sáng thứ Sáu, rồi {sum(v['p8080_33_benign'] for v in AUD.values())} lần với nhãn BENIGN vào chiều cùng ngày", "label_audit.json", all(v["p8080_33_benign"] == 0 for k, v in AUD.items() if "Friday-WorkingHours-Afternoon" not in k))
KS = (("PORTSCAN", "PortScan"), ("BOT", "Bot"), ("DOS HULK", "DoS Hulk"))
for k, z in KS: c(f"{z} | {CM['RF'][idx[k]][0]} | {DM[k]['missed']} | {DM[k]['missed_in_small_leaf']}", "dt_missed.json", CM["DT"][idx[k]][0] == DM[k]["missed"])
c(f"Các nhãn khác | {r['missed'] - sum(CM['RF'][idx[k]][0] for k, _ in KS)} | {d['missed'] - sum(DM[k]['missed'] for k, _ in KS)}", "dt_missed.json"); q = DM["PORTSCAN"]
c(f"{q['missed_in_small_leaf']} trong {q['missed']} flow bị bỏ sót rơi vào những nút lá rất nhỏ, và {q['missed_in_single_sample_leaf']} flow", "dt_missed.json"); c(f"tổng cộng {q['train_in_small']['BENIGN']} mẫu mang nhãn BENIGN", "dt_missed.json", q["benign_origin"] == {"Thursday-Afternoon-Infilteration": q["train_in_small"]["BENIGN"]}); c(f"nhận đúng {q['rf_right']} trong {q['missed']} flow", "dt_missed.json"); c(f"{q['missed_in_small_leaf']} trong {q['missed']} flow PortScan bị bỏ sót", "dt_missed.json"); c(f"nhiều hơn Random Forest {d['missed'] - r['missed']} flow tấn công", A); c(f"{q['missed'] - CM['RF'][10][0]} flow trong số đó là PortScan", "dt_missed.json")
C = E["confidence"]; c(f"{pct(C['right_median'], 1)} với dự đoán đúng và {pct(C['wrong_median'], 1)} với dự đoán sai", A)
for z in C["bins"]:
    if z["n"]: c(f"{vn(z['lo'], 1)} – {vn(z['lo'] + .1, 1)} | {vn(z['n'])} | {pct(z['acc'])}", A)
c(f"Có {HC['ge_098']} dự đoán sai với Confidence từ 98% trở lên, trong đó {HC['pairs_ge_098']['BENIGN -> PORTSCAN']} là", "rf_high_conf_errors.json")
h = next(q for q in TH["RF"]["thresholds"] if abs(q["t"] - .3) < 1e-9); c(f"xuống 0,3 giảm số bỏ sót còn {h['missed']} nhưng tăng số báo nhầm lên {h['false_alarm']}", "thresholds.json")
R1, F1 = 1 - mis(r), fpr(r); pv = lambda p: p * R1 / (p * R1 + (1 - p) * F1); c(f"{pct(pv(att / N), 1)} cảnh báo của Random Forest là đúng", "tính lại, công thức PPV"); c(f"chỉ còn {pct(pv(.001), 1)}: trong một triệu flow có khoảng {vn(1000 * R1)} cảnh báo đúng và {vn(999000 * F1)} cảnh báo nhầm", "tính lại, công thức PPV"); c(f"tấn công chiếm {pct(att / N)}", A)
sz = lambda p: (R / "Model" / p).stat().st_size
c(" | ".join(["Tỷ lệ bỏ sót", pct(mis(d), 3), pct(mis(r), 3), pct(mis(l), 3), pct(IF["cm"][1][0] / att)]), A); c(" | ".join(["Tỷ lệ báo nhầm", pct(fpr(d), 3), pct(fpr(r), 3), pct(fpr(l), 3), pct(IF["cm"][0][1] / ben, 3)]), A)
c("Thời gian dự đoán tập test | " + " | ".join(vn(float(v), 2) + " giây" for v in (dm["Prediction Time (Seconds)"], rm["Prediction_Time_Seconds"], lm["Prediction_Time_Seconds"], im["Prediction Time (Seconds)"])), "Model/")
c(f"Kích thước file mô hình | {vn(sz('Decision Tree/decision_tree.joblib') / 2**20, 2)} MB | {vn(sz('Random Forest/random_forest.joblib') / 2**20, 1)} MB | {vn(sz('Logistic Regression/logistic_regression.joblib') / 1024)} KB | {vn(sz('Isolation Forest/isolation_forest.joblib') / 2**20, 1)} MB", "Model/")
# --- dữ liệu ---
c(f"tổng cộng {vn(sum(v['rows'] for v in FL.values()))} dòng và 79 cột", "files_labels.json"); c("308.381 dòng | Xóa, còn 2.522.362 dòng", "Data IDS.ipynb", "308,381" in NB["Data IDS"] and "2,522,362" in NB["Data IDS"]); c("1.358 ô trong dữ liệu gốc", "Data IDS.ipynb", "1358 " in NB["Data IDS"]); c("2.775 ô", "Data IDS.ipynb", "2,775" in NB["Data IDS"])
im_ = EDA["init_win_median"]
for k, v in (("Init_Win_bytes_forward", 911027), ("Init_Win_bytes_backward", 1216341)): c(f"{k} | {vn(v)} ô ({pct(v / 2522362, 1)} số dòng) | Coi là thiếu, điền trung vị ({vn(im_[k])})", "Data IDS.ipynb, eda.json", str(v) in NB["Data IDS"])
neg = {a: int(z) for a, z in re.findall(r"^\s*(?:\d+\s+)?(\S.*?)\s{2,}(\d+)\s*$", NB["Data IDS"][NB["Data IDS"].find("Negative Count"):].split("\n\n")[0], re.M)}; hd = sum(v for k, v in neg.items() if "Header" in k or k == "min_seg_size_forward"); ti = sum(v for k, v in neg.items() if re.match(r"Flow |Fwd IAT Min", k) and "Header" not in k)
c("3.404 ô", "Data IDS.ipynb", ti == 3404); c("127 ô", "Data IDS.ipynb", hd == 127)
RAW = {}; lab = lambda k: re.sub(r"(?i)^web attack .+? (brute force|xss|sql injection)$", lambda g: "Web " + {"brute force": "Brute Force", "xss": "XSS", "sql injection": "SQL Injection"}[g[1].lower()], k)
for v in FL.values():
    for k, z in v["labels"].items(): RAW[lab(k)] = RAW.get(lab(k), 0) + z
CLN = {NM[x]: int(re.search(rf"^{re.sub('[–-]', '.', x)} +(\d+)$", NB["Data IDS"], re.M)[1]) for x in L}; TOT = sum(CLN.values())
for i, x in enumerate(L): k = NM[x]; z = CLN[k]; ts = sum(CM["RF"][i]); c(" | ".join([k, vn(RAW[k]), vn(z), vn(100 * z / TOT, 2 if z > 500 else 4) + "%", vn(z - ts), vn(ts)]), "files_labels.json, Data IDS.ipynb, cm_RF.csv")
c(" | ".join(["Tổng", vn(sum(RAW.values())), vn(TOT), "100%", vn(TOT - N), vn(N)]), "files_labels.json, Data IDS.ipynb, cm_RF.csv", TOT == 2522362)
g3 = CLN["DoS Hulk"] + CLN["DDoS"] + CLN["PortScan"]; c(f"BENIGN chiếm {pct(CLN['BENIGN'] / 2522362)} dữ liệu. Ba loại tấn công lớn nhất là DoS Hulk, DDoS và PortScan chiếm {pct(g3 / 2522362)}, còn 11 loại khác chỉ chiếm {pct((2522362 - CLN['BENIGN'] - g3) / 2522362)}", "Data IDS.ipynb")
dc = lambda k: pct(1 - CLN[k] / RAW[k], 1); c(f"SSH-Patator giảm {dc('SSH-Patator')}, PortScan giảm {dc('PortScan')} và DoS Hulk giảm {dc('DoS Hulk')}, trong khi BENIGN chỉ giảm {dc('BENIGN')}", "files_labels.json"); c("khoảng 190 nghìn lần", "Data IDS.ipynb", 185e3 < CLN["BENIGN"] / 11 < 195e3)
ds = EDA["dist"]; a = ds["Flow Duration"]["raw_median"]; z = ds["Packet Length Mean"]["raw_median"]; c(f"{vn(a['ATTACK'] / 1e6, 2)} giây, so với {vn(a['BENIGN'] / 1e6, 2)} giây", "eda.json"); c(f"{vn(z['ATTACK'], 1)} byte so với {vn(z['BENIGN'], 1)} byte", "eda.json"); c(f"Total Fwd Packets là {vn(ds['Total Fwd Packets']['skew'], 1)}", "eda.json"); c(f"{EDA['corr']['pairs_ge_0.95']} cặp có hệ số tương quan tuyệt đối từ 0,95", "eda.json")
c(f"Có {vn(TWN['twin'])} dòng test ({pct(TWN['twin_share'])})", "twins.json"); c(f"Macro F1 của Random Forest là {pct(TWN['RF']['non_twin']['macro_f1'])} và của Decision Tree là {pct(TWN['DT']['non_twin']['macro_f1'])}", "twins.json"); pb = EDA["port_by_label"]["BOT"]; c(f"{vn(pb['8080'])} trong {vn(CLN['Bot'])} flow đi đến cổng 8080", "eda.json"); c("đánh giá trên cùng một tập test", "same_split.json", all(v["same_rows_as_RF"] and v["same_order"] for v in SP.values()))
# --- huấn luyện ---
c("86,72% | 8.004 giây", "Decision Tree.ipynb", "0.8672" in NB["Decision Tree"] and "8004.10" in NB["Decision Tree"]); c(f"{pct(float(rm['Best_CV_Macro_F1']))} | {vn(float(rm['Tuning_Time_Seconds']))} giây | {vn(float(rm['Training_Time_Seconds']))} giây", "Model/Random Forest"); c(f"{pct(float(lm['Best_CV_Macro_F1']))} | {vn(float(lm['Tuning_Time_Seconds']))} giây | {vn(float(lm['Training_Time_Seconds']))} giây", "Model/Logistic Regression"); c(f"{vn(float(im['Training Time (Seconds)']))} giây", "Model/Isolation Forest")
c("16 × 3 = 48", "Decision Tree.ipynb", "totalling 48 fits" in NB["Decision Tree"]); c("10% train (201.796 mẫu)", "Random Forest.ipynb", "201,796" in NB["Random Forest"]); c("4 × 2 = 8", "Random Forest.ipynb", "totalling 8 fits" in NB["Random Forest"]); c("5% train (100.904 mẫu)", "Logistic Regression.ipynb", "100,904" in NB["Logistic Regression"]); c("3 × 2 = 6", "Logistic Regression.ipynb", "totalling 6 fits" in NB["Logistic Regression"]); c("sáu lần huấn luyện của Logistic Regression đều dừng ở giới hạn 30 vòng lặp trước khi hội tụ; lần huấn luyện cuối hội tụ sau 35 vòng", "Logistic Regression.ipynb", "hội tụ trong tuning: 6" in NB["Logistic Regression"] and "theo lớp: [35]" in NB["Logistic Regression"])
# --- Bảng 1.2, 2.2, 3.1, 3.2, 3.4, 3.12, 3.17 ---
tab = lambda *h: next(t for t in TAB if tuple(t[0][:len(h)]) == h)
for w in tab("Nhãn", "Cách thực hiện", "Cổng đích")[1:]:
    if len(w) == 3: q = EDA["port_by_label"][next(x for x in L if NM[x] == w[0])]; c(" | ".join([w[0], w[1], "Nhiều cổng" if q["_unique"] == 1000 else max((k for k in q if k != "_unique"), key=q.get)]), "eda.json")
def grid(name, f=str): return " ".join(f"{k.split('__')[1]}: " + f(v) for k, v in ast.literal_eval(re.search(r"^param_\w+ = (\{.*?^\})", SRC(name), re.S | re.M)[1]).items())
z = lambda v: ", ".join({None: "không giới hạn", "sqrt": "căn bậc hai", .5: "50%"}.get(q, str(q)) for q in v)
c(f"Decision Tree | GridSearchCV, 3 phần | Toàn bộ train ({vn(TOT - N)} mẫu) | {grid('Decision Tree', z)} | ", "Decision Tree.ipynb"); c(f"Random Forest | RandomizedSearchCV, 2 phần, {re.search('TUNING_TREES = ([0-9]+)', SRC('Random Forest'))[1]} cây | 10% train (201.796 mẫu) | {grid('Random Forest', z)} | ", "Random Forest.ipynb")
c(f"Logistic Regression | RandomizedSearchCV, 2 phần | 5% train (100.904 mẫu) | {grid('Logistic Regression', lambda v: '; '.join(f'{q:g}'.replace('.', ',') for q in v))} | ", "Logistic Regression.ipynb")
IC = {k: re.search(rf"^{k} = (\S+)$", SRC("Isolation Forest"), re.M)[1] for k in ("N_ESTIMATORS", "MAX_SAMPLES", "CONTAMINATION")}; c(f"Cố định: {IC['N_ESTIMATORS']} cây, {vn(int(IC['MAX_SAMPLES']))} mẫu mỗi cây, contamination {IC['CONTAMINATION'].replace('.', ',')}", "Isolation Forest.ipynb")
c("criterion = entropy, max_depth = 60, min_samples_leaf = 1, min_samples_split = 2", "Decision Tree.ipynb", all(re.search(rf"{k}\W+{v}\b", NB["Decision Tree"]) for k, v in (("criterion", "entropy"), ("max_depth", 60), ("min_samples_leaf", 1), ("min_samples_split", 2))))
MD = json.loads(T("Model/Random Forest/model_metadata.json")); bp = {k.split("__")[-1]: v for k, v in MD["best_params_from_tuning"].items()}; c(f"max_depth = {bp['max_depth']}, max_features = {z([bp['max_features']])}, min_samples_leaf = {bp['min_samples_leaf']}, min_samples_split = {bp['min_samples_split']}; {MD['n_estimators']} cây", "model_metadata.json")
VN = {json.loads(T(k + ".ipynb"))["metadata"]["language_info"]["version"] for k in (*NB, "Isolation Forest")}; RQ = dict(re.findall(r"^(scikit-learn|pandas|numpy)==(\S+)$", T("backend/requirements.txt"), re.M)); TR = T("docs/TEST_REPORT.md")
c(f"Python | {'/'.join(VN)}, chạy trong Jupyter Notebook | {re.search('Python ([0-9.]+[0-9])', TR)[1]}", "notebook, docs/TEST_REPORT.md"); c(f"scikit-learn {RQ['scikit-learn']}, pandas {RQ['pandas']}, NumPy {RQ['numpy']}", "backend/requirements.txt"); c("Hạt giống ngẫu nhiên | 42 | 42", "notebook", all("RANDOM_STATE = 42" in SRC(k) for k in (*NB, "Isolation Forest") if k != "Data IDS")); c("RAM 16 GB | Windows 11, 12 CPU logic, RAM 16 GB", "Random Forest.ipynb, docs/TEST_REPORT.md", "máy 16 GB" in T("Random Forest.ipynb") and "Windows 11, 12 CPU logic, 16 GB RAM" in TR)
FK = {"Thứ Hai": "Monday", "Thứ Ba": "Tuesday", "Thứ Tư": "Wednesday", "Thứ Năm, sáng": "Thursday-WorkingHours-Morning", "Thứ Năm, chiều": "Thursday-WorkingHours-Afternoon", "Thứ Sáu, sáng": "Friday-WorkingHours-Morning", "Thứ Sáu, chiều (1)": "Friday-WorkingHours-Afternoon-PortScan", "Thứ Sáu, chiều (2)": "Friday-WorkingHours-Afternoon-DDos"}
for k, f in FK.items(): q = next(v for a, v in FL.items() if a.startswith(f)); g = dict(q["labels"]); b0 = g.pop("BENIGN"); c(" | ".join([k, vn(q["mb"], 1), vn(q["rows"]), vn(b0), "; ".join(f"{lab(a)} {vn(v)}" for a, v in sorted(g.items(), key=lambda q: -q[1])) or "–"]), "files_labels.json")
c(" | ".join(["Tổng", vn(sum(v["mb"] for v in FL.values()), 1), vn(sum(RAW.values())), vn(RAW["BENIGN"]), vn(sum(RAW.values()) - RAW["BENIGN"])]), "files_labels.json", len(FL) == 8)
for w in csv.DictReader((EV / "rf_error_examples.csv").open(encoding="utf-8")): c(" | ".join([f"{NM[w['y']]} → {NM[w['p']]}", w["n"], pct(float(w["conf"])), f"{float(w['Destination Port']):.0f}", vn(float(w["Flow Duration"])), f"{float(w['Total Fwd Packets']):.0f} / {float(w['Total Backward Packets']):.0f}"]), "rf_error_examples.csv")
SV = json.loads(T("poc/config/severity_rules.json"))["by_label"]; nl = {x.replace("–", "-"): NM[x] for x in L}
for a, v in (("Nghiêm trọng", "Critical"), ("Cao", "High"), ("Trung bình", "Medium"), ("Thấp", "Low")): w = next(w for w in tab("Mức độ", "Loại tấn công") if w[0] == a); c(" | ".join(w), "poc/config/severity_rules.json", set(w[1].split(", ")) == {nl[k] for k, q in SV.items() if q == v})
G = tab("Nhóm", "Số lượng", "Đặc trưng"); c(" | ".join(G[-1]), "model_metadata.json", sum(int(w[1]) for w in G[1:-1]) == int(G[-1][1]) == len(MD["features"]) == 70)
# --- website ---
CD, SE = T("docs/CLOUD_DEPLOYMENT.md"), T("docs/SECURITY.md"); PE = T("deploy/production.env")
for s, k in (("Backend | 97/97 đạt", "97/97"), ("Frontend | 18/18 đạt", "18/18"), ("E2E trên trình duyệt | 17/17 đạt", "17/17"), ("Quy trình PCAP (PoC) | 45/45 đạt", "45/45"), ("Backend | 49 đạt", "49 backend đạt"), ("Quy trình PCAP (PoC) | 23 đạt, 9 bỏ qua", "PoC 23 đạt, 9 bỏ qua"), ("API | 53/53 đạt", "API 53/53"), ("Trình duyệt | 2/2 đạt | 11 trang", "trình duyệt 2/2"), ("48.000 flow được xử lý trong 10,4 giây", "48.000 flow xong trong 10,4 giây"), ("0,33 giây", "chậm nhất 0,33 giây"), ("600 cảnh báo", "600 cảnh báo"), ("63 file gốc", "63 file gốc")): c(s, "docs/TEST_REPORT.md", k in TR)
c("tổng cộng 177 phép thử", "tính lại", 97 + 18 + 17 + 45 == 177)
for s, k, t in (("50 MB mỗi file; 50.000 flow và 600 giây mỗi phân tích; 100 MB mỗi người dùng", '"upload_max_mb":50,"max_flows":50000,"processing_timeout_s":600', PE), ("giới hạn bộ nhớ 600 MB", "JOB_MEMORY_MB=600", PE), ("mỗi 24 giờ, giữ 3 bản", "giữ 3 bản", CD), ("1 GB RAM, 2 vCPU", "1 GB RAM, 2 vCPU, volume 0,5 GB", CD), ("khoảng ngày 26/01/2027", "2027-01-26", CD), ("volume bị xóa sau 30 ngày", "xóa volume sau 30 ngày", CD), ("xóa sau 90 ngày", '"retention_days":90', PE), ("bị xóa sau 24 giờ", "UNUSED_UPLOAD_HOURS=24", PE), ("tối thiểu 10 ký tự, băm bằng Argon2id", "tối thiểu 10 ký tự", SE), ("Tối đa 5 lần đăng ký mỗi giờ từ một địa chỉ IP; tạm khóa sau 5 lần", "tối đa 5 lần mỗi giờ từ một IP", SE), ("sáu cách vượt lớp cách ly", "6 kiểu", SE), ("https://sentinel-web-production-ec5e0913.up.railway.app", "https://sentinel-web-production-ec5e0913.up.railway.app", CD)): c(s, "docs/, deploy/production.env", k in t)
# --- văn bản ---
ALL = "\n".join(DOC)
for s in ("Trần Anh Dũng", "Vi Văn Tuấn", "Hoàng Minh Thành", "Nguyễn Quang Khải", "ThS. Hà Thị Thanh"): c(s, "danh sách do nhóm sửa trong file Word")
for w in ("Error!", "cập nhật trường", "TODO", "@gmail", "C:\\Users"):
    if w in ALL: bad.append((w, "văn bản", "không được có trong báo cáo"))
for s in ("giám sát theo thời gian thực", "an toàn tuyệt đối"): assert all("không" in t or "chưa" in t for t in DOC if s in t), s
if __name__ == "__main__":
    print(F.name, "| phép đối chiếu:", n, "| không đạt:", len(bad))
    for q in bad: print("  KHÔNG ĐẠT:", q)
    if "--left" in sys.argv:
        for i, t in enumerate(DOC):
            u = list(t)
            for x, y in hit.get(i, []): u[x:y] = "·" * (y - x)
            u = "".join(u); k = [u[max(0, q.start() - 35):q.end() + 25] for q in re.finditer(r"(?<![\w.,–])\d[\d.,]*\d(?![\w])%?", u) if not re.search(r"(Hình|Bảng|mục|Chương|\[|\() ?$", u[:q.start()])]
            if k: print(i, "‖".join(k))
    sys.exit(bool(bad))
