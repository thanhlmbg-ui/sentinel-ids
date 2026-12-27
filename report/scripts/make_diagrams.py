"""Vẽ các sơ đồ của báo cáo. python make_diagrams.py [tên hàm ...]"""
import json,sys
import numpy as np
from matplotlib.patches import Rectangle
from figstyle import *
G,GE="#f5f5f5","#bdbdbd"; O,OE="#fef1ea","#f47230"; T,TE="#e6f8f4","#00b894"; V,VE="#f0edfc","#6a4ce2"; RD,RE="#fdecec","#dc3c3d"
def ml():
    d=Dia(7.6); d.box(.1,.1,15.3,7.4,"",G,GE); d.txt(.45,7.1,"Trí tuệ nhân tạo (Artificial Intelligence)",9,INK,"left",b=True); d.box(.5,.4,14.5,6.35,"","#ffffff","#257de0"); d.txt(.85,6.35,"Học máy (Machine Learning): học quy luật từ dữ liệu",9,INK,"left",b=True)
    d.box(.85,.75,8.6,5.2,"","#f7faff","#84b9f3"); d.txt(5.15,5.55,"Học có giám sát (Supervised Learning)",8.8,INK,b=True); d.txt(5.15,4.95,"Dữ liệu huấn luyện có nhãn cho cả 15 lớp\nKết quả: tên loại lưu lượng",8.3)
    for x,n,c,e in((1.1,"Decision\nTree",O,OE),(3.85,"Random\nForest","#eef4fd","#257de0"),(6.6,"Logistic\nRegression",T,TE)): d.box(x,2.55,2.6,1.35,n,c,e,b=True)
    d.txt(5.15,1.55,"Bài toán phân loại đa lớp: bình thường\nhoặc một trong 14 loại tấn công",8.3,INK)
    d.box(9.75,.75,4.95,5.2,"","#faf9ff","#b3a5f0"); d.txt(12.22,5.42,"Học không giám sát\n(Unsupervised Learning)",8.8,INK,b=True); d.txt(12.22,4.45,"Chỉ học từ lưu lượng bình thường",8.3); d.box(10.9,2.55,2.65,1.35,"Isolation\nForest",V,VE,b=True); d.txt(12.22,1.55,"Bài toán phát hiện bất thường:\nbình thường hoặc bất thường",8.3,INK); d.save("so_do_ml")
def ids():
    d=Dia(8.3); y=5.9
    for x,w,t in((.1,2.3,"Internet"),(3.1,2.3,"Tường lửa"),(6.1,2.3,"Switch")): d.box(x,y,w,1.1,t,G,GE)
    d.arr((2.4,y+.55),(3.1,y+.55),st="<|-|>"); d.arr((5.4,y+.55),(6.1,y+.55),st="<|-|>"); d.box(10.6,7.0,3.2,.95,"Máy chủ",G,GE); d.box(10.6,5.3,3.2,.95,"Máy trạm",G,GE); d.arr((8.4,y+.7),(10.6,7.45),st="<|-|>"); d.arr((8.4,y+.4),(10.6,5.8),st="<|-|>")
    d.txt(4.25,7.35,"Lưu lượng đi qua trực tiếp",8); d.arr((7.25,5.9),(7.25,4.5),"#257de0",1.6); d.txt(7.45,5.15,"Cổng phản chiếu (mirror\nport) gửi bản sao gói tin",8,INK2,"left")
    d.a.add_patch(Rectangle((.1,.1),15.3,3.1,fc="#f7faff",ec="#257de0",ls=(0,(5,3)),lw=1,zorder=0)); d.txt(15.1,2.8,"Phạm vi của đề tài: phân tích file đã lưu, không chặn kết nối",8.3,INK,"right",b=True)
    d.box(5.95,3.6,2.6,.9,"Bắt gói tin",G,GE)
    for x,w,t,b in((.4,3.0,"File PCAP, PCAPNG\nhoặc CSV",False),(4.3,3.3,"Trích xuất network flow\nvà 70 đặc trưng",False),(8.5,2.8,"Random Forest\ngán nhãn",True),(12.2,2.95,"Cảnh báo, chuyên\nviên xác minh",False)): d.box(x,.6,w,1.4,t,b=b)
    for a,b in((3.4,4.3),(7.6,8.5),(11.3,12.2)): d.arr((a,1.3),(b,1.3),"#257de0")
    d.a.plot([5.95,1.9,1.9],[4.05,4.05,2.4],color="#257de0",lw=1.4,zorder=1); d.arr((1.9,2.6),(1.9,2.0),"#257de0"); d.save("so_do_ids")
def flow():
    d=Dia(8.4); d.txt(3.6,8.1,"Các gói tin của một kết nối (số liệu minh họa)",8.8,INK,b=True); d.box(.1,7.1,2.1,.7,"Máy A",G,GE); d.box(5.1,7.1,2.1,.7,"Máy B",G,GE); d.a.plot([1.15,1.15],[.3,7.1],color=AXIS,lw=1); d.a.plot([6.15,6.15],[.3,7.1],color=AXIS,lw=1)
    P=[(0,1,"SYN, 0 byte"),(20,0,"SYN-ACK, 0 byte"),(40,1,"ACK, 0 byte"),(50,1,"Yêu cầu HTTP, 300 byte"),(90,0,"Trả lời, 1.400 byte"),(95,0,"Trả lời, 600 byte"),(120,1,"ACK, 0 byte")]
    for i,(t,f,n) in enumerate(P):
        y=6.45-i*.93; a,b=(1.15,6.15) if f else (6.15,1.15); d.arr((a,y),(b,y-.18),"#257de0" if f else "#f47230",1.5); d.txt(3.65,y+.17,n,7.8,INK); d.txt(.95,y if f else y-.18,f"{t} ms",7.3,ha="right")
    d.arr((7.35,4),(8.2,4),lw=2); d.box(8.3,5.15,7.1,2.65,"","#f7faff","#257de0"); d.txt(8.55,7.42,"Khóa của flow",8.8,INK,"left",b=True); d.txt(8.55,6.2,"IP nguồn, IP đích, cổng nguồn, cổng đích,\ngiao thức. Chiều đi (Forward) là chiều của\ngói đầu tiên; chiều về là Backward.",8.3,INK,"left")
    d.box(8.3,.1,7.1,4.85,"","#ffffff","#257de0"); d.txt(8.55,4.57,"Một dòng dữ liệu cho mô hình",8.8,INK,"left",b=True)
    L=[("Flow Duration","120.000 µs"),("Total Fwd / Backward Packets","4 / 3"),("Total Length of Fwd Packets","300 byte"),("Total Length of Bwd Packets","2.000 byte"),("Bwd Packet Length Max","1.400 byte"),("Flow Packets/s","58,33"),("Flow IAT Mean","20.000 µs"),("… đủ 70 đặc trưng","")]
    for i,(a,b) in enumerate(L): d.txt(8.55,4.05-i*.5,a,8.2,INK,"left"); d.txt(15.15,4.05-i*.5,b,8.2,INK,"right")
    d.save("so_do_flow")
def days():
    d=Dia(6.6); X=[1.35+i*2.84 for i in range(5)]; N=["Thứ Hai\n03/7/2017","Thứ Ba\n04/7/2017","Thứ Tư\n05/7/2017","Thứ Năm\n06/7/2017","Thứ Sáu\n07/7/2017"]
    M=[("Chỉ có lưu lượng\nbình thường",0),("FTP-Patator\n9:20 – 10:20",1),("DoS slowloris, 9:47\nSlowhttptest, 10:14\nHulk, 10:43\nGoldenEye, 11:10",1),("Web Brute Force,\n9:20\nXSS, 10:15\nSQL Injection, 10:40",1),("Botnet ARES\n10:02 – 11:02",1)]; A=[("Chỉ có lưu lượng\nbình thường",0),("SSH-Patator\n14:00 – 15:00",1),("Heartbleed\n15:12 – 15:32",1),("Infiltration,\n14:19 – 15:45\nBước 2: quét cổng\ntừ máy đã bị chiếm",1),("PortScan,\n13:55 – 15:29\nDDoS LOIT,\n15:56 – 16:16",1)]
    for x,n in zip(X,N): d.box(x,5.45,2.76,1.05,n,G,GE,b=True)
    for y,h,l,r in((2.85,2.5,"Sáng",M),(.1,2.65,"Chiều",A)):
        d.box(.1,y,1.15,h,l,G,GE,b=True)
        for x,(t,a) in zip(X,r): d.box(x,y,2.76,h,t,RD if a else "#eef4fd",RE if a else "#257de0",fs=7.7)
    d.save("lich_thu_thap")
def process():
    d=Dia(7.6); B=[("1. Thu thập","8 file CSV của\nCIC-IDS2017\n2.830.743 dòng"),("2. Khảo sát","Phân bố nhãn, giá trị\nthiếu, vô hạn, âm,\ntrùng, tương quan"),("3. Làm sạch","Bỏ dòng trùng,\nthay giá trị lỗi\nbằng trung vị"),("4. Chọn đặc trưng","78 xuống 70\nđặc trưng, giữ\n15 nhãn"),("5. Chia dữ liệu","80% train, 20% test,\nphân tầng theo nhãn"),("6. Huấn luyện","4 mô hình, dò tham\nsố bằng kiểm định\nchéo trên train"),("7. Đánh giá","Đo trên test, kiểm\nđịnh thống kê,\nphân tích lỗi"),("8. Vận hành","Chọn Random Forest,\nđưa vào Sentinel IDS")]
    for i,(a,b) in enumerate(B):
        c=i if i<4 else 7-i; x=.1+c*3.9; y=4.35 if i<4 else .1; d.box(x,y,3.4,3.1,"","#eef4fd" if i not in(5,6) else "#fff7e6","#257de0" if i not in(5,6) else "#e0a100"); d.txt(x+1.7,y+2.55,a,8.8,INK,b=True); d.txt(x+1.7,y+1.2,b,8.1,INK)
        if i<3: d.arr((x+3.4,y+1.55),(x+3.9,y+1.55),lw=1.5)
        if 3<i<7: d.arr((x,y+1.55),(x-.5,y+1.55),lw=1.5)
    d.arr((13.5,4.35),(13.5,3.2),lw=1.5); d.save("quy_trinh")
def tree():
    N={x["path"]:x for x in json.loads((EV/"dt_depth.json").read_text(encoding="utf-8"))["top"]}; from make_charts import nm
    d=Dia(8.9); P={"":(5.05,6.75,5.4),"L":(1.2,3.75,5.4),"R":(8.9,3.75,5.4),"LL":(.05,.1,3.8),"LR":(3.92,.1,3.8),"RL":(7.79,.1,3.8),"RR":(11.65,.1,3.8)}; C={"":"Nút gốc","L":"Cổng đích ≤ 80,5","R":"Cổng đích > 80,5","LL":"Cổng đích ≤ 79,5","LR":"Cổng đích = 80","RL":"Kéo dài ≤ 4,04 giây","RR":"Kéo dài > 4,04 giây"}
    for a,b in(("","L"),("","R"),("L","LL"),("L","LR"),("R","RL"),("R","RR")): x,y,w=P[a]; u,v,k=P[b]; d.arr((x+w/2,y),(u+k/2,v+(2.05 if len(b)==1 else 2.55)))
    for p,(x,y,w) in P.items():
        n=N[p]; h=2.05 if len(p)<2 else 2.55; d.box(x,y,w,h,"","#eef4fd" if len(p)<2 else "#ffffff"); d.txt(x+w/2,y+h-.35,C[p],8.6,INK,b=True); t=f"{vn(n['samples'])} mẫu, entropy {vn(n['impurity'],3)}"
        if len(p)<2: d.txt(x+w/2,y+h-.92,t,8); d.txt(x+w/2,y+.42,f"Chia tiếp: {n['feature']} ≤ {vn(n['threshold'],1)}",8,INK)
        else:
            d.txt(x+w/2,y+h-.82,t,7.4); q=n["top"]; s="8 lớp tấn công web và DoS,\nmỗi lớp khoảng 12%" if p=="LR" else "\n".join(f"{nm(l)}: {vn(100*v,1)}%" for l,v in q[:3]); d.txt(x+w/2,y+.8,s,7.9,INK)
    d.save("cay_that")
def rf():
    d=Dia(8.3); d.box(5.2,7.25,5.1,.95,"Tập train: 2.017.889 mẫu",G,GE,b=True); X=[.2,4.1,8.0,11.9]
    for i,x in enumerate(X):
        k=["1","2","3","60"][i]; d.arr((7.75,7.25),(x+1.7,6.55)); d.box(x,5.45,3.4,1.1,f"Mẫu bootstrap {k}\nrút có hoàn lại",G,GE,fs=8.2); d.arr((x+1.7,5.45),(x+1.7,5.05)); d.box(x,2.75,3.4,2.3,"","#eef4fd"); d.txt(x+1.7,4.68,f"Cây {k}",8.8,INK,b=True)
        p=[(1.7,4.3),(1.05,3.72),(2.35,3.72),(.7,3.12),(1.35,3.12),(2.05,3.12),(2.7,3.12)]
        for a,b in((0,1),(0,2),(1,3),(1,4),(2,5),(2,6)): d.a.plot([x+p[a][0],x+p[b][0]],[p[a][1],p[b][1]],color="#257de0",lw=1,zorder=3)
        d.a.scatter([x+q[0] for q in p],[q[1] for q in p],s=26,c=["#257de0"]*3+["#84b9f3"]*4,zorder=4); d.arr((x+1.7,2.75),(7.75,2.05))
    d.txt(11.65,3.9,"…",14,INK); d.box(3.0,1.05,9.5,1.0,"Lấy trung bình điểm của 60 cây cho từng lớp",O,OE,b=True); d.txt(7.75,.6,"Nhãn dự đoán là lớp có điểm trung bình cao nhất. Điểm đó được báo cáo là Confidence.\nTại mỗi nút, cây chỉ xét 8 đặc trưng chọn ngẫu nhiên trong 70 đặc trưng.",8,INK); d.save("rf_co_che")
def lr():
    d=Dia(4.3); B=[(.1,2.45,"70 đặc trưng\ncủa một flow",G,GE),(3.05,2.65,"Thay giá trị thiếu,\nchuẩn hóa về\ntrung bình 0,\nđộ lệch chuẩn 1","#eef4fd","#257de0"),(6.2,2.85,"15 điểm tuyến tính\n$z_k = w_k^T x + b_k$",T,TE),(9.55,2.7,"Softmax: đổi 15\nđiểm thành 15 số\ncộng lại bằng 1",T,TE),(12.75,2.65,"Chọn lớp có\nđiểm lớn nhất",O,OE)]
    for i,(x,w,t,c,e) in enumerate(B):
        d.box(x,1.3,w,2.5,t,c,e,fs=8.3)
        if i<4: d.arr((x+w,2.55),(B[i+1][0],2.55),lw=1.5)
    d.txt(7.75,.6,"Mô hình có 15 × 70 trọng số và 15 hệ số chặn, tổng cộng 1.065 tham số. Ranh giới giữa hai lớp bất kỳ là một siêu phẳng.",8.2,INK); d.save("lr_co_che")
def iso():
    r=np.random.default_rng(5); X=r.normal([0,0],[.8,.8],(120,2)); X=np.vstack([X,[3.3,3.0]]); f,ax=fig(7.6,ncols=2)
    def cut(i,seed):
        g=np.random.default_rng(seed); lo,hi=X.min(0)-.3,X.max(0)+.3; idx=np.arange(len(X)); o=[]
        while len(idx)>1 and len(o)<40:
            j=g.integers(2); a,b=X[idx,j].min(),X[idx,j].max()
            if a==b: continue
            s=g.uniform(a,b); o.append((j,s,lo.copy(),hi.copy()))
            if X[i,j]<s: idx=idx[X[idx,j]<s]; hi[j]=s
            else: idx=idx[X[idx,j]>=s]; lo[j]=s
        return o
    c=int(np.argmin(((X[:-1])**2).sum(1))); ex=[np.mean([len(cut(i,s)) for s in range(500)]) for i in(len(X)-1,c)]; print("độ dài đường đi trung bình",ex)
    pick=[min(range(200),key=lambda s:abs(len(cut(i,s))-e)) for i,e in((len(X)-1,ex[0]),(c,ex[1]))]
    for a,i,s,t in zip(ax,(len(X)-1,c),pick,("Điểm khác biệt","Điểm nằm giữa đám đông")):
        k=cut(i,s); a.scatter(*X.T,s=12,c="#a8a8a8",lw=0)
        for j,v,lo,hi in k: (a.plot([v,v],[lo[1],hi[1]],color=IF,lw=1.1) if j==0 else a.plot([lo[0],hi[0]],[v,v],color=IF,lw=1.1))
        a.scatter(*X[i],s=60,c=ATT if i==len(X)-1 else BEN,edgecolors="white",zorder=5); a.set_title(f"{t}: {len(k)} lần chia"); a.set(xlabel="Đặc trưng 1",ylabel="Đặc trưng 2",xticks=[],yticks=[],xlim=(X[:,0].min()-.3,X[:,0].max()+.3),ylim=(X[:,1].min()-.3,X[:,1].max()+.3)); a.grid(False)
    save(f,"if_co_lap"); (EV/"if_illustration.json").write_text(json.dumps(dict(note="dữ liệu mô phỏng",mean_path=ex)),encoding="utf-8")
def split():
    d=Dia(7.9); d.box(4.5,6.85,6.5,.95,"Dữ liệu sạch: 2.522.362 mẫu, 15 nhãn",G,GE,b=True); d.box(.1,5.05,11.2,1.05,"Train 80%: 2.017.889 mẫu, dùng để dò tham số và huấn luyện","#eef4fd","#257de0",b=True); d.box(12.0,5.05,3.4,1.05,"Test 20%:\n504.473 mẫu",RD,RE,b=True); d.arr((6.5,6.85),(5.7,6.1)); d.arr((9.3,6.85),(13.7,6.1))
    B=[("Decision Tree","Dò tham số: toàn bộ\ntrain, 16 cấu hình,\nkiểm định chéo 3 phần\nHuấn luyện: toàn bộ",O,OE),("Random Forest","Dò tham số: 10% train,\n4 cấu hình, kiểm định\nchéo 2 phần\nHuấn luyện: toàn bộ,\n60 cây","#eef4fd","#257de0"),("Logistic Regression","Dò tham số: 5% train,\n3 cấu hình, kiểm định\nchéo 2 phần\nHuấn luyện: toàn bộ",T,TE),("Isolation Forest","Không dò tham số\nHuấn luyện: chỉ\n1.677.187 mẫu\nbình thường",V,VE)]
    for i,(a,b,c,e) in enumerate(B): x=.1+i*2.84; d.box(x,1.5,2.68,2.9,"",c,e); d.txt(x+1.34,4.02,a,7.4,INK,b=True); d.txt(x+1.34,2.65,b,7,INK); d.arr((x+1.34,5.05),(x+1.34,4.4))
    d.box(12.0,1.5,3.4,2.9,"Chỉ dùng để đo\nkết quả cuối cùng,\nkhông tham gia\nhuấn luyện hay\ndò tham số",RD,RE,fs=8.1); d.arr((13.7,5.05),(13.7,4.4)); d.box(.1,.1,15.3,.95,"Cùng 504.473 mẫu test cho cả bốn mô hình",G,GE)
    for x in(1.44,4.28,7.12,9.96,13.7): d.arr((x,1.5),(x,1.05))
    d.save("chia_du_lieu")
def arch():
    d=Dia(8.6); d.box(.1,3.55,2.7,1.9,"Trình duyệt\nReact,\nTypeScript",G,GE); d.a.add_patch(Rectangle((3.95,.1),11.45,8.4,fc="#fbfcff",ec="#257de0",ls=(0,(5,3)),lw=1)); d.txt(4.2,8.15,"Một container Docker, chạy Linux",8.8,INK,"left",b=True)
    d.box(4.3,3.55,3.0,1.9,"FastAPI\nĐăng nhập, phân\nquyền, API,\ngiao diện"); d.arr((2.8,4.5),(4.3,4.5),"#257de0",1.6,st="<|-|>"); d.txt(3.35,4.85,"HTTPS",7.8)
    d.box(8.4,5.75,6.6,2.05,"","#fff7e6","#e0a100"); d.txt(11.7,7.42,"Tiến trình phân tích, mỗi lúc một việc",8.4,INK,b=True); d.box(8.65,5.95,2.95,1.1,"CICFlowMeter (Java)\nđọc PCAP, tạo flow","#ffffff","#e0a100",fs=7.8); d.box(11.95,5.95,2.85,1.1,"scikit-learn\nRandom Forest","#ffffff","#e0a100",fs=7.8,b=True); d.arr((11.6,6.5),(11.95,6.5)); d.arr((7.3,5.0),(8.4,6.3),"#257de0",1.4)
    d.box(8.4,.45,6.6,2.6,"",G,GE); d.txt(11.7,2.67,"Volume /data, còn lại sau khi deploy lại",8.4,INK,b=True); d.box(8.65,.7,1.95,1.5,"SQLite\n(WAL)","#ffffff",GE,fs=8); d.box(10.72,.7,1.95,1.5,"File tải lên,\nkết quả","#ffffff",GE,fs=8); d.box(12.8,.7,1.95,1.5,"Bản sao lưu\nhằng ngày","#ffffff",GE,fs=8); d.arr((7.3,4.0),(8.4,2.1),"#257de0",1.4,st="<|-|>"); d.arr((12.2,5.75),(12.2,3.05),"#e0a100",1.4,st="<|-|>"); d.txt(12.4,4.4,"Flow, dự đoán,\ncảnh báo",8,ha="left"); d.save("kien_truc")
def pipe():
    d=Dia(7.2); B=[("1. Kiểm tra file","Nhận dạng theo nội\ndung, giới hạn dung\nlượng"),("2. Chuyển đổi","PCAPNG thành PCAP,\nso lại nội dung"),("3. Trích xuất","CICFlowMeter gom gói\nthành flow hai chiều"),("4. Ánh xạ","Khớp tên với 70 đặc\ntrưng; thiếu một đặc\ntrưng là dừng"),("5. Tiền xử lý","Giá trị lỗi thay bằng\ntrung vị lưu từ dữ liệu\nhuấn luyện"),("6. Dự đoán","Random Forest trả về\nnhãn và Confidence"),("7. Cảnh báo","Nhãn khác BENIGN\nsinh một cảnh báo"),("8. Lưu và hiển thị","Cơ sở dữ liệu,\nDashboard, báo cáo")]
    for i,(a,b) in enumerate(B):
        c=i if i<4 else 7-i; x=.1+c*3.9; y=4.0 if i<4 else .1; m=i in(4,5); d.box(x,y,3.4,2.95,"","#fff7e6" if m else "#eef4fd","#e0a100" if m else "#257de0"); d.txt(x+1.7,y+2.4,a,8.8,INK,b=True); d.txt(x+1.7,y+1.15,b,8.1,INK)
        if i<3: d.arr((x+3.4,y+1.48),(x+3.9,y+1.48),lw=1.5)
        if 3<i<7: d.arr((x,y+1.48),(x-.5,y+1.48),lw=1.5)
    d.arr((13.5,4.0),(13.5,3.05),lw=1.5); d.save("xu_ly_pcap")
def cloud():
    d=Dia(8.8); d.box(.1,7.1,4.3,1.6,"Máy của nhóm\nĐóng gói theo danh sách\nfile cho phép",G,GE,fs=8.2); d.box(5.55,7.1,4.4,1.6,"Railway build image Docker\nChạy test trên Linux,\nkhông đạt thì dừng","#fff7e6","#e0a100",fs=8.2); d.box(11.1,7.1,4.3,1.6,"Bản mới thay bản cũ\nsau khi kiểm tra\n/api/health đạt","#eef4fd","#257de0",fs=8.2); d.arr((4.4,7.9),(5.55,7.9),lw=1.5); d.arr((9.95,7.9),(11.1,7.9),lw=1.5); d.arr((13.25,7.1),(13.25,6.45),lw=1.5)
    d.a.add_patch(Rectangle((.1,.1),15.3,6.3,fc="#fbfcff",ec="#257de0",ls=(0,(5,3)),lw=1)); d.txt(.35,6.05,"Website đang chạy: các lớp kiểm soát một file tải lên",8.8,INK,"left",b=True)
    L=[("1. Đường truyền","HTTPS bắt buộc, HSTS, cookie Secure, CSRF token"),("2. Tài khoản","Đăng nhập, vai trò Analyst hoặc Admin, phải được phê duyệt mới tải file"),("3. File","Tối đa 50 MB, 50.000 flow, 100 MB mỗi người; nhận dạng theo nội dung"),("4. Tiến trình","Landlock và seccomp: không mở mạng, không chạy chương trình ngoài danh sách"),("5. Tài nguyên","Mỗi lúc một phân tích, tối đa 600 giây, giới hạn bộ nhớ 600 MB")]
    for i,(a,b) in enumerate(L): y=4.62-i*1.08; d.box(.4,y,3.2,.98,a,b=True,fs=8.4); d.box(3.7,y,11.4,.98,b,"#ffffff",fs=8.2)
    d.save("cloud")
A=[ml,ids,flow,days,process,tree,rf,lr,iso,split,arch,pipe,cloud]
if __name__=="__main__":
    for q in A:
        if len(sys.argv)<2 or q.__name__ in sys.argv[1:]: q()
