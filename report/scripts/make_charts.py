"""Vẽ mọi biểu đồ số liệu của báo cáo từ report/evidence và Model/. python make_charts.py [tên hình ...]"""
import json,sys
import numpy as np,pandas as pd
from matplotlib.colors import LinearSegmentedColormap,PowerNorm
from matplotlib.ticker import FuncFormatter,NullLocator,FixedLocator
from figstyle import *
J=lambda n: json.loads((EV/n).read_text(encoding="utf-8"))
S={"BENIGN":"BENIGN","BOT":"Bot","DDOS":"DDoS","DOS GOLDENEYE":"DoS GoldenEye","DOS HULK":"DoS Hulk","DOS SLOWHTTPTEST":"DoS Slowhttptest","DOS SLOWLORIS":"DoS slowloris","FTP-PATATOR":"FTP-Patator","HEARTBLEED":"Heartbleed","INFILTRATION":"Infiltration","PORTSCAN":"PortScan","SSH-PATATOR":"SSH-Patator","WEB ATTACK – BRUTE FORCE":"Web Brute Force","WEB ATTACK – SQL INJECTION":"Web SQL Injection","WEB ATTACK – XSS":"Web XSS"}
nm=lambda l: S[l.replace("\ufffd","–")]
cm=lambda k: pd.read_csv(EV/f"cm_{k}.csv",index_col=0,encoding="utf-8").rename(index=nm,columns=nm)
CLEAN={"BENIGN":2096484,"DoS Hulk":172849,"DDoS":128016,"PortScan":90819,"DoS GoldenEye":10286,"FTP-Patator":5933,"DoS slowloris":5385,"DoS Slowhttptest":5228,"SSH-Patator":3219,"Bot":1953,"Web Brute Force":1470,"Web XSS":652,"Infiltration":36,"Web SQL Injection":21,"Heartbleed":11}
VN=FuncFormatter(lambda v,_: vn(v)); PC=FuncFormatter(lambda v,_: vn(v*100)+"%")
def labels():
    f,a=fig(9.2); k=list(CLEAN)[::-1]; v=[CLEAN[x] for x in k]; y=np.arange(len(k)); c=[BEN if x=="BENIGN" else ATT for x in k]
    a.hlines(y,1,v,color=c,lw=1.6); a.scatter(v,y,s=34,c=c,zorder=3); a.set_xscale("log"); a.set(xlim=(1,2.4e7),yticks=y,yticklabels=k,xlabel="Số mẫu sau làm sạch (thang logarit)"); a.grid(axis="y",visible=False); a.xaxis.set_minor_locator(NullLocator()); a.xaxis.set_major_locator(FixedLocator([1,10,100,1e3,1e4,1e5,1e6])); a.xaxis.set_major_formatter(VN)
    for i,x in enumerate(v): a.annotate(vn(x),(x,i),xytext=(6,0),textcoords="offset points",va="center",fontsize=8)
    a.scatter([],[],c=BEN,s=34,label="Bình thường"); a.scatter([],[],c=ATT,s=34,label="Tấn công"); a.legend(loc="lower right"); save(f,"nhan")
def dist():
    d=J("eda.json")["dist"]; T={"Flow Duration":("Flow Duration (µs)",[0,2,4,6,8]),"Flow Bytes/s":("Flow Bytes/s (byte/giây)",[0,3,6,9]),"Flow Packets/s":("Flow Packets/s (gói/giây)",[0,2,4,6]),"Packet Length Mean":("Packet Length Mean (byte)",[0,1,2,3]),"Total Fwd Packets":("Total Fwd Packets (gói)",[0,1,2,3,4,5]),"Bwd Packet Length Max":("Bwd Packet Length Max (byte)",[0,1,2,3,4])}
    f,ax=fig(10.2,nrows=2,ncols=3)
    for a,(k,(t,tk)) in zip(ax.flat,T.items()):
        q=d[k]; e=np.linspace(0,q["max"],61)
        for n,c,l in(("BENIGN",BEN,"Bình thường"),("ATTACK",ATT,"Tấn công")):
            h=np.array(q["hist"][n],float); h=100*h/h.sum(); a.stairs(h,e,color=c,lw=1.4,label=l); a.stairs(h,e,color=c,alpha=.12,fill=True)
        a.set_title(t,fontweight="normal",fontsize=8.5,loc="left"); x=[np.log1p(10.**i) if i else 0 for i in tk]; lab=["0"]+[f"$10^{{{i}}}$" for i in tk[1:]]; a.set_xticks(x,lab); a.set_xlim(0,q["max"]); a.yaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v)+"%")); a.tick_params(labelsize=7.5)
        if k=="Total Fwd Packets": a.set_xlim(0,np.log1p(1000))
    f.legend(*ax[0,0].get_legend_handles_labels(),loc="outside upper center",ncols=2); f.supylabel("Tỷ lệ mẫu trong mỗi nhóm",fontsize=8.5,color=INK2); save(f,"phan_bo")
def corr():
    c=pd.read_csv(EV/"correlation.csv",index_col=0); F=["Total Fwd Packets","Subflow Fwd Packets","Total Backward Packets","Subflow Bwd Packets","Total Length of Bwd Packets","Subflow Bwd Bytes","Fwd Header Length","Fwd Header Length.1","Packet Length Mean","Average Packet Size","Max Packet Length","Bwd Packet Length Mean","Avg Bwd Segment Size","Bwd Packet Length Max","Flow Duration","Flow IAT Max","Fwd IAT Max","Idle Max","Flow Packets/s","Bwd Packets/s","Init_Win_bytes_backward","Destination Port"]
    m=LinearSegmentedColormap.from_list("d",["#1b64be","#84b9f3","#f3f3f3","#f0a3a3","#b82a2b"]); f,a=fig(11.5,w=13.5); i=a.imshow(c.loc[F,F],cmap=m,vmin=-1,vmax=1,aspect="equal"); a.grid(False); a.set_xticks(range(len(F)),F,rotation=90,fontsize=7); a.set_yticks(range(len(F)),F,fontsize=7); a.spines[:].set_visible(False)
    a.set_xticks(np.arange(-.5,len(F)),minor=True); a.set_yticks(np.arange(-.5,len(F)),minor=True); a.grid(which="minor",color="white",lw=.8); a.tick_params(which="minor",length=0); b=f.colorbar(i,ax=a,shrink=.7,pad=.02,ticks=[-1,-.5,0,.5,1]); b.outline.set_visible(False); b.ax.set_yticklabels(["−1","−0,5","0","0,5","1"]); b.set_label("Hệ số tương quan Pearson"); save(f,"tuong_quan")
def depth():
    d=pd.DataFrame(J("dt_depth.json")["curve"]); d=d[d.depth>=3]; f,a=fig(7.4); a.plot(d.depth,d.train_f1,"-o",ms=4,color="#666666",label="Tập train"); a.plot(d.depth,d.test_f1,"-o",ms=4,color=DT,label="Tập test"); a.set(xlabel="Độ sâu tối đa được giữ lại của cây đã huấn luyện",ylabel="Macro F1",ylim=(0,1.08),xlim=(2,65)); a.yaxis.set_major_formatter(PC); a.set_xticks([5,10,15,20,25,30,40,50,60])
    b=d.loc[d.test_f1.idxmax()]; e=d.iloc[-1]; a.annotate(f"Cao nhất trên test: {pct(b.test_f1)}\nở độ sâu {int(b.depth)}",(b.depth,b.test_f1),xytext=(b.depth,.62),ha="center",fontsize=8,arrowprops=dict(arrowstyle="-",color=AXIS)); a.annotate(pct(e.train_f1),(60,e.train_f1),xytext=(0,6),textcoords="offset points",ha="center",fontsize=8); a.annotate(pct(e.test_f1),(60,e.test_f1),xytext=(0,-13),textcoords="offset points",ha="center",fontsize=8); a.legend(loc="lower right"); save(f,"do_sau")
def trees():
    d=pd.DataFrame(J("rf_model_analysis.json")["trees"]); f,(a,b)=fig(6.4,ncols=2); a.plot(d.trees,d.macro_f1,"-o",ms=4,color=RF); a.set(ylim=(.8,.92),xlabel="Số cây được dùng",title="Macro F1 trên test"); a.yaxis.set_major_formatter(PC); a.annotate(pct(d.macro_f1.iloc[-1]),(60,d.macro_f1.iloc[-1]),xytext=(-2,-13),textcoords="offset points",ha="center",fontsize=8)
    b.plot(d.trees,d.errors,"-o",ms=4,color=RF); b.set(ylim=(0,2100),xlabel="Số cây được dùng",title="Số mẫu dự đoán sai"); b.yaxis.set_major_formatter(VN); b.annotate(vn(d.errors.iloc[0]),(1,d.errors.iloc[0]),xytext=(7,-2),textcoords="offset points",fontsize=8); b.annotate(vn(d.errors.iloc[-1]),(60,d.errors.iloc[-1]),xytext=(-2,7),textcoords="offset points",ha="center",fontsize=8)
    for x in(a,b): x.set_xticks([1,10,20,30,40,50,60])
    save(f,"so_cay")
def compare():
    M=[("Accuracy",.998567,.998264,.485027),("Macro Precision",.908634,.914659,.224052),("Macro Recall",.904711,.897477,.819900),("Macro F1",.903892,.899621,.240770)]; f,a=fig(8.2); h=.25
    for j,(n,c) in enumerate((("Random Forest",RF),("Decision Tree",DT),("Logistic Regression",LR))):
        for i,m in enumerate(M): y=len(M)-1-i+(1-j)*(h+.02); a.barh(y,m[1+j],height=h,color=c,label=n if i==0 else None); a.text(m[1+j]+.008,y,pct(m[1+j]),va="center",fontsize=8)
    a.set(yticks=range(4),yticklabels=[m[0] for m in M][::-1],xlim=(0,1.12),xticks=np.arange(0,1.01,.2)); a.xaxis.set_major_formatter(PC); a.grid(axis="y",visible=False); f.legend(loc="outside upper center",ncols=3); save(f,"so_sanh")
def f1s(c): c=c.to_numpy(float); t=np.diag(c); return 2*t/(c.sum(0)+c.sum(1))
def perclass():
    r=cm("RF"); n=r.sum(axis=1); o=sorted(range(15),key=lambda i:n.iloc[i]); f,a=fig(10.4); y=np.arange(15); a.hlines(y,0,1,color=GRID,lw=.6)
    for k,c,l,m,s in(("LR",LR,"Logistic Regression","D",20),("DT",DT,"Decision Tree","s",22),("RF",RF,"Random Forest","o",30)): a.scatter(f1s(cm(k))[o],y+dict(RF=.27,DT=0,LR=-.27)[k],s=s,c=c,marker=m,label=l,zorder=3,edgecolors="white",linewidths=.8)
    a.set(yticks=y,yticklabels=[f"{r.index[i]} ({vn(n.iloc[i])})" for i in o],xlim=(-.02,1.03),xlabel="F1 trên tập test. Trong ngoặc là số mẫu test của lớp."); a.xaxis.set_major_formatter(PC); a.grid(axis="y",visible=False); h,l=a.get_legend_handles_labels(); f.legend(h[::-1],l[::-1],loc="outside upper center",ncols=3); save(f,"f1_lop")
def cmrf():
    r=cm("RF"); v=r.to_numpy(float); p=v/v.sum(1,keepdims=True); m=LinearSegmentedColormap.from_list("b",["#ffffff","#cce3fd","#84b9f3","#257de0","#0f4a96"]); f,a=fig(11.97,w=14.5); a.imshow(p,cmap=m,norm=PowerNorm(.45,0,1),aspect="auto"); a.grid(False)
    for i in range(15):
        for j in range(15):
            if v[i,j]: a.text(j,i,vn(v[i,j]),ha="center",va="center",fontsize=5.5 if v[i,j]>99999 else 6.4,color="white" if p[i,j]>.3 else INK)
    a.set_xticks(range(15),r.columns,rotation=45,ha="right",rotation_mode="anchor",fontsize=7.5); a.set_yticks(range(15),r.index,fontsize=7.5); a.set(xlabel="Nhãn dự đoán",ylabel="Nhãn trong dữ liệu"); a.spines[:].set_visible(False); a.set_xticks(np.arange(-.5,15),minor=True); a.set_yticks(np.arange(-.5,15),minor=True); a.grid(which="minor",color="#dddddd",lw=.5); a.tick_params(which="minor",length=0); save(f,"ma_tran_rf")
def errors():
    d=J("error_analysis.json"); K=[("false_alarm","Báo nhầm: flow bình thường\nbị dự đoán là tấn công"),("missed","Bỏ sót: tấn công bị dự đoán\nlà bình thường"),("wrong_type","Sai loại: nhận ra tấn công\nnhưng gán nhầm loại")]; f,a=fig(6)
    for j,(k,n,c) in enumerate((("RF","Random Forest",RF),("DT","Decision Tree",DT))):
        for i,(e,_) in enumerate(K): y=2-i+(.5-j)*.36; a.barh(y,d[k][e],height=.33,color=c,label=n if i==0 else None); a.text(d[k][e]+5,y,vn(d[k][e]),va="center",fontsize=8.5)
    a.set(yticks=range(3),yticklabels=[x[1] for x in K][::-1],xlim=(0,500),xlabel="Số mẫu trên tập test 504.473 mẫu"); a.grid(axis="y",visible=False); f.legend(loc="outside upper center",ncols=2); save(f,"loai_loi")
def ifperf():
    z=np.load(EV/"if_scores.npz"); d=J("if_model_analysis.json"); t=pd.read_csv(R/"Model/Isolation Forest/attack_detection_by_label.csv",encoding="utf-8",encoding_errors="replace"); f,(a,b)=fig(8,ncols=2,gridspec_kw=dict(width_ratios=[1,1.12])); a.plot(z["rc"],z["pr"],color=IF); a.axhline(.16884,color=INK2,lw=1.2,ls=(0,(6,4))); a.text(.02,.09,"Đoán ngẫu nhiên: 16,9%",ha="left",fontsize=8,color=INK2); a.scatter([.455739],[.902555],s=42,c=IF,edgecolors="white",zorder=4); a.annotate("Ngưỡng đang dùng\n(Recall 45,57%,\nPrecision 90,26%)",(.455739,.902555),xytext=(.5,.93),fontsize=8,va="center"); a.set(xlabel="Recall",ylabel="Precision",xlim=(0,1),ylim=(0,1.05),title="Đường Precision-Recall"); a.xaxis.set_major_formatter(PC); a.yaxis.set_major_formatter(PC)
    t=t.iloc[::-1]; y=np.arange(len(t)); b.barh(y,t.Detection_Recall,height=.6,color=IF); b.set(yticks=y,yticklabels=[nm(x) for x in t.Actual_Label],xlim=(0,1.22),xticks=[0,.5,1],title="Tỷ lệ phát hiện theo loại tấn công"); b.xaxis.set_major_formatter(PC); b.grid(axis="y",visible=False)
    for i,v in enumerate(t.Detection_Recall): b.text(v+.02,i,pct(v,1),va="center",fontsize=7.5)
    save(f,"if_ket_qua")
def ifscore():
    z=np.load(EV/"if_scores.npz"); e=z["edges"]; f,a=fig(6.6)
    for h,c,l in((z["hb"],BEN,"Bình thường"),(z["ha"],ATT,"Tấn công")): h=100*h/h.sum(); a.stairs(h,e,color=c,lw=1.5,label=l); a.stairs(h,e,color=c,alpha=.12,fill=True)
    a.axvline(0,color=INK2,lw=1.3,ls=(0,(6,4))); y=a.get_ylim()[1]; a.text(.004,y*.93,"Ngưỡng 0: bên phải bị coi là bất thường",fontsize=8,color=INK2); a.set(xlabel="Điểm bất thường (đổi dấu của decision_function; càng lớn càng bất thường)",ylabel="Tỷ lệ mẫu trong mỗi nhóm"); a.yaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v)+"%")); a.xaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v,1).replace("-","−"))); a.legend(loc="center right"); save(f,"if_diem")
def importance():
    d=J("rf_model_analysis.json"); p=pd.DataFrame(d["permutation"]).iloc[::-1]; y=np.arange(len(p)); f,(a,b)=fig(9.4,ncols=2,sharey=True); a.barh(y,p.gini,height=.6,color=RF); a.set(yticks=y,yticklabels=p.feature,title="Độ quan trọng theo Gini",xlim=(0,.076)); a.xaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v*100)+"%"))
    q=(d["base"]["macro_f1"]-p.macro_f1)*100; b.barh(y,q,height=.6,color=RF); b.errorbar(q,y,xerr=p.macro_f1_sd*100,fmt="none",ecolor=INK2,elinewidth=1); b.axvline(0,color=AXIS,lw=.8); b.set(title="Macro F1 giảm khi xáo trộn đặc trưng",xlabel="Điểm phần trăm",xlim=(-1.5,19)); b.xaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v)))
    for i,(u,v) in enumerate(zip(p.gini,q)):
        a.text(u+.001,i,pct(u,1),va="center",fontsize=7.5)
        if v>2: b.text(v+p.macro_f1_sd.iloc[i]*100+.3,i,vn(v,1),va="center",fontsize=7.5)
    for x in(a,b): x.grid(axis="y",visible=False)
    save(f,"quan_trong")
def pairs():
    d=pd.read_csv(EV/"rf_confusion_pairs.csv",encoding="utf-8"); c=list(d.columns); print(c); d=d.head(9).iloc[::-1]; y=np.arange(len(d)); f,a=fig(6.8); k=[("BENIGN" in str(r[c[0]])) for _,r in d.iterrows()]; m=["BENIGN" in str(r[c[1]]) for _,r in d.iterrows()]; col=["#257de0" if u else "#dc3c3d" if v else "#8a8a8a" for u,v in zip(k,m)]; a.barh(y,d[c[2]],height=.6,color=col); a.set(yticks=y,yticklabels=[f"{nm(r[c[0]])} → {nm(r[c[1]])}" for _,r in d.iterrows()],xlim=(0,205),xlabel="Số mẫu"); a.grid(axis="y",visible=False)
    for i,v in enumerate(d[c[2]]): a.text(v+2,i,vn(v),va="center",fontsize=8)
    for n,cc in(("Báo nhầm","#257de0"),("Bỏ sót","#dc3c3d"),("Sai loại tấn công","#8a8a8a")): a.barh([0],[0],color=cc,label=n)
    a.legend(loc="lower right"); save(f,"cap_nham")
def origin():
    d=J("label_audit.json"); O=[("Monday-WorkingHours","Thứ Hai"),("Tuesday-WorkingHours","Thứ Ba"),("Wednesday-workingHours","Thứ Tư"),("Thursday-WorkingHours-Morning-WebAttacks","Thứ Năm, sáng"),("Thursday-WorkingHours-Afternoon-Infilteration","Thứ Năm, chiều"),("Friday-WorkingHours-Morning","Thứ Sáu, sáng"),("Friday-WorkingHours-Afternoon-PortScan","Thứ Sáu, chiều (PortScan)"),("Friday-WorkingHours-Afternoon-DDos","Thứ Sáu, chiều (DDoS)")][::-1]; v=[d[k+".pcap_ISCX.csv"] for k,_ in O]; y=np.arange(8); f,(a,b)=fig(7.6,ncols=2,sharey=True)
    p=[x["benign_same_as_portscan"] for x in v]; a.barh(y,p,height=.6,color=BEN); a.set(yticks=y,yticklabels=[n for _,n in O],title="Trùng đặc trưng với mẫu PortScan",xlim=(0,720),xlabel="Số flow mang nhãn BENIGN")
    s=[x["p8080_33_benign"] for x in v]; t=[x["p8080_33_bot"] for x in v]; b.barh(y,s,height=.6,color=BEN,label="Nhãn BENIGN"); b.barh(y,t,height=.6,left=s,color=ATT,label="Nhãn Bot"); b.set(title="Cổng 8080, 3 gói đi và 3 gói về",xlim=(0,790),xlabel="Số flow"); b.legend(loc="upper right")
    for x,w in((a,p),(b,[i+j for i,j in zip(s,t)])):
        x.grid(axis="y",visible=False)
        for i,q in enumerate(w): x.text(q+10,i,vn(q),va="center",fontsize=8)
    save(f,"nguon_loi")
def conf():
    z=np.load(EV/"rf_confidence.npz"); k=list(z.keys()); print(k,[z[x].shape for x in k]); e=np.linspace(0,1,51) if "edges" not in k else z["edges"]; f,ax=fig(7.6,nrows=2,sharex=True); r,w=(z[[x for x in k if x!="edges"][0]],z[[x for x in k if x!="edges"][1]])
    for a,h,c,t in((ax[0],r,"#666666",f"Dự đoán đúng ({vn(r.sum())} mẫu)"),(ax[1],w,ATT,f"Dự đoán sai ({vn(w.sum())} mẫu)")): g=100*h/h.sum(); a.bar((e[:-1]+e[1:])/2,g,width=(e[1]-e[0])*.86,color=c); a.set_title(t,loc="left"); a.yaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v)+"%")); a.set_xlim(.25,1.01)
    ax[1].set_xlabel("Confidence của lớp được chọn"); ax[1].xaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v,1))); f.supylabel("Tỷ lệ mẫu trong nhóm",fontsize=8.5,color=INK2); save(f,"confidence")
def threshold():
    d=pd.DataFrame(J("thresholds.json")["RF"]["thresholds"]); f,a=fig(7); a.plot(d.t,d.false_alarm,"-o",ms=4.5,color=BEN,label="Báo nhầm (trên 419.297 flow bình thường)"); a.plot(d.t,d.missed,"-s",ms=4.5,color=ATT,label="Bỏ sót (trên 85.176 flow tấn công)"); a.set_yscale("log"); a.set(ylim=(1,2e4),xlim=(0,.95),xlabel="Ngưỡng trên tổng điểm của 14 lớp tấn công (1 − điểm của BENIGN)",ylabel="Số mẫu (thang logarit)"); a.yaxis.set_major_formatter(VN); a.xaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v,1))); a.yaxis.set_minor_locator(NullLocator())
    for t in(.05,.3,.5,.9): q=d[np.isclose(d.t,t)].iloc[0]; a.annotate(vn(q.false_alarm),(t,q.false_alarm),xytext=(0,7 if t<.8 else -14),textcoords="offset points",ha="center",fontsize=8); a.annotate(vn(q.missed),(t,q.missed),xytext=(9 if t<.1 else 0,-3 if t<.1 else 7 if t>.8 else -14),textcoords="offset points",ha="left" if t<.1 else "center",fontsize=8)
    f.legend(loc="outside upper center",ncols=1); save(f,"nguong")
def ppv():
    x=np.logspace(-4,np.log10(.3),200); f,a=fig(7); 
    for n,c,t,q in(("Decision Tree",DT,1-328/85176,359/419297),("Random Forest",RF,1-84/85176,460/419297),("Isolation Forest",IF,38818/85176,4191/419297)): p=x*t/(x*t+(1-x)*q); a.plot(x,p,color=c,label=n); g=.001*t/(.001*t+.999*q); a.scatter([.001],[g],s=32,c=c,edgecolors="white",zorder=4); a.annotate(pct(g,1),(.001,g),xytext=dict(zip(("Decision Tree","Random Forest","Isolation Forest"),((-7,5),(7,-9),(5,6))))[n],textcoords="offset points",ha="left" if n!="Decision Tree" else "right",fontsize=8)
    a.set_xscale("log"); a.axvline(.16884,color=INK2,lw=1.2,ls=(0,(6,4))); a.text(.155,.06,"Tập test: 16,9%",ha="right",fontsize=8,color=INK2); a.set(xlabel="Tỷ lệ flow tấn công trong mạng (thang logarit)",ylabel="Tỷ lệ cảnh báo đúng",ylim=(0,1.03),xlim=(1e-4,.3)); a.yaxis.set_major_formatter(PC); a.xaxis.set_major_locator(FixedLocator([1e-4,1e-3,1e-2,.1])); a.xaxis.set_minor_locator(NullLocator()); a.xaxis.set_major_formatter(FuncFormatter(lambda v,_: vn(v*100,2 if v<.001 else 1 if v<.01 else 0)+"%")); f.legend(loc="outside upper center",ncols=3); save(f,"ty_le_nen")
A=[labels,dist,corr,depth,trees,compare,perclass,cmrf,errors,ifperf,ifscore,importance,pairs,origin,conf,threshold,ppv]
if __name__=="__main__":
    for q in A:
        if len(sys.argv)<2 or q.__name__ in sys.argv[1:]: q()
