"""Phân tích độ tin cậy trên các model ĐÃ LƯU (chỉ đọc, không huấn luyện lại). python analyze_extra.py twins|threshold|depth"""
import json,sys,time
from pathlib import Path
import joblib,numpy as np,pandas as pd
from sklearn.metrics import f1_score,roc_auc_score,average_precision_score
R=Path(__file__).resolve().parents[2]; O=R/"report/evidence"; t0=time.time()
def save(n,d): (O/n).write_text(json.dumps(d,ensure_ascii=False,indent=1),encoding="utf-8"); print(json.dumps(d,ensure_ascii=False)[:6000])
def load(p):
    c=pd.read_csv(p,nrows=0).columns; d=pd.read_csv(p,dtype={k:np.float32 for k in c if k!="Label"}); y=d.pop("Label").astype(str).to_numpy(); print(p.name,d.shape,round(time.time()-t0),"s",flush=True); return d,y
def model(p):
    m=joblib.load(p); return m.get("model",m.get("pipeline")) if isinstance(m,dict) else m
def split(m,X):
    for _,s in m.steps[:-1]: X=s.transform(X)
    return m.steps[-1][1],np.asarray(X,np.float32)
def ev(y,p):
    b=y=="BENIGN"; return dict(n=int(len(y)),accuracy=float((y==p).mean()),macro_f1=float(f1_score(y,p,labels=np.unique(y),average="macro",zero_division=0)),errors=int((y!=p).sum()),false_alarm=int((b&(p!="BENIGN")).sum()),missed=int((~b&(p=="BENIGN")).sum()),benign=int(b.sum()),attack=int((~b).sum()))
RF,DT=R/"Model/Random Forest/random_forest.joblib",R/"Model/Decision Tree/decision_tree.joblib"
D=R/"IDS/Random Forest"
if sys.argv[1]=="twins":
    X,y=load(D/"test.csv"); T,yt=load(D/"train.csv")
    ht=pd.util.hash_pandas_object(T,index=False).to_numpy(); h=pd.util.hash_pandas_object(X,index=False).to_numpy()
    n_dup=int(len(ht)-len(np.unique(ht))); del T
    tw=np.isin(h,ht); lab=pd.Series(yt).groupby(ht).agg(lambda s:s.iloc[0] if s.nunique()==1 else "*").reindex(h[tw]).to_numpy()
    r=dict(test=int(len(y)),twin=int(tw.sum()),twin_share=float(tw.mean()),train_rows_repeated=n_dup,twin_same_label=int((lab==y[tw]).sum()),twin_conflict=int((lab!=y[tw]).sum()),by_label={l:dict(n=int((y==l).sum()),twin=int(tw[y==l].sum())) for l in np.unique(y)})
    for n,p in(("RF",RF),("DT",DT)):
        q=np.asarray(model(p).predict(X)).astype(str); r[n]=dict(all=ev(y,q),twin=ev(y[tw],q[tw]),non_twin=ev(y[~tw],q[~tw]),recall_non_twin={l:float((q[~tw&(y==l)]==l).mean()) if (~tw&(y==l)).any() else None for l in np.unique(y)})
    save("twins.json",r)
elif sys.argv[1]=="threshold":
    X,y=load(D/"test.csv"); a=y!="BENIGN"; r={}
    for n,p in(("RF",RF),("DT",DT)):
        m=model(p); P=m.predict_proba(X); s=1-P[:,list(m.classes_).index("BENIGN")]
        q=dict(roc_auc=float(roc_auc_score(a,s)),pr_auc=float(average_precision_score(a,s)),thresholds=[])
        for t in(.05,.1,.2,.3,.4,.5,.6,.7,.8,.9): k=s>=t; q["thresholds"].append(dict(t=t,false_alarm=int((k&~a).sum()),missed=int((~k&a).sum()),fpr=float(k[~a].mean()),recall=float(k[a].mean()),precision=float(a[k].mean())))
        q["ops"]=[dict(fpr_target=x,fpr=float((s[~a]>np.quantile(s[~a],1-x)).mean()),recall=float((s[a]>np.quantile(s[~a],1-x)).mean())) for x in (.0005,.001,.002,.005,.01,.02)]
        r[n]=q
        if n=="RF": np.savez_compressed(O/"rf_attack_score.npz",edges=np.linspace(0,1,41),benign=np.histogram(s[~a],np.linspace(0,1,41))[0],attack=np.histogram(s[a],np.linspace(0,1,41))[0])
    save("thresholds.json",r)
else:
    m=model(DT); X,y=load(D/"test.csv"); t,X=split(m,X); T,yt=load(D/"train.csv"); _,T=split(m,T); k=t.tree_; C=t.classes_.astype(str); pred=C[k.value[:,0,:].argmax(1)]
    def walk(Z,Y,ds):
        n=np.zeros(len(Z),np.int64); o={}; i=np.arange(len(Z))
        for d in range(0,k.max_depth+1):
            if d in ds: p=pred[n]; o[d]=float(f1_score(Y,p,average="macro",zero_division=0)),float((Y==p).mean())
            f=k.feature[n]; g=f>=0; L=Z[i,np.where(g,f,0)]<=k.threshold[n]; n=np.where(g,np.where(L,k.children_left[n],k.children_right[n]),n)
        return o
    ds=[1,2,3,4,5,6,8,10,12,15,18,20,25,30,35,40,50,k.max_depth]; te,tr=walk(X,y,ds),walk(T,yt,ds)
    names=list(m.feature_names_in_); top=[]
    def node(i,d,path):
        w=k.value[i,0]; w=w/w.sum(); j=np.argsort(-w)[:3]
        top.append(dict(node=int(i),depth=d,path=path,feature=names[k.feature[i]] if k.feature[i]>=0 else None,threshold=float(k.threshold[i]),impurity=float(k.impurity[i]),samples=int(k.n_node_samples[i]),top=[(C[q],float(w[q])) for q in j]))
        if d<3 and k.feature[i]>=0: node(k.children_left[i],d+1,path+"L"); node(k.children_right[i],d+1,path+"R")
    node(0,0,"")
    save("dt_depth.json",dict(depth=int(k.max_depth),leaves=int(t.get_n_leaves()),nodes=int(k.node_count),curve=[dict(depth=d,test_f1=te[d][0],test_acc=te[d][1],train_f1=tr[d][0],train_acc=tr[d][1]) for d in ds],top=top))
print(round(time.time()-t0),"s")
