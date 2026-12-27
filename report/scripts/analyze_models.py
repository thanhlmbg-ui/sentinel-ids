"""Phân tích thêm trên các model ĐÃ LƯU (chỉ đọc, không huấn luyện lại). python analyze_models.py rf|if"""
import json,sys,time
from pathlib import Path
import joblib,numpy as np,pandas as pd
from sklearn.metrics import f1_score,roc_curve,precision_recall_curve,roc_auc_score,average_precision_score,confusion_matrix
R=Path(__file__).resolve().parents[2]; O=R/"report/evidence"; rng=np.random.default_rng(42)
def save(n,d): (O/n).write_text(json.dumps(d,ensure_ascii=False,indent=1),encoding="utf-8")
d=pd.read_csv(R/"IDS/Random Forest/test.csv") if sys.argv[1]=="rf" else pd.read_csv(R/"IDS/Isolation Forest/test.csv")
y=d.pop("Label").astype(str).to_numpy()
if sys.argv[1]=="rf":
    m=joblib.load(R/"Model/Random Forest/random_forest.joblib"); m=m.get("model",m.get("pipeline")) if isinstance(m,dict) else m
    rf=m.steps[-1][1] if hasattr(m,"steps") else m
    X=d
    for _,s in (m.steps[:-1] if hasattr(m,"steps") else []): X=s.transform(X)
    X=np.asarray(X,np.float32); C=rf.classes_; b=C=="BENIGN"; rf.n_jobs=-1
    print(type(rf).__name__,X.shape,rf.n_estimators,flush=True)
    def ev(p): return dict(macro_f1=f1_score(y,p,average="macro",zero_division=0),missed=int(((y!="BENIGN")&(p=="BENIGN")).sum()),false_alarm=int(((y=="BENIGN")&(p!="BENIGN")).sum()),errors=int((y!=p).sum()))
    P=np.zeros((len(X),len(C))); tr=[]
    for k,t in enumerate(rf.estimators_,1):
        P+=t.predict_proba(X)
        if k in(1,2,3,5,8,10,15,20,30,40,50,60): tr.append(dict(trees=k,**ev(C[P.argmax(1)])))
    base=ev(C[P.argmax(1)]); print(base,flush=True)
    imp=pd.Series(rf.feature_importances_,index=d.columns).sort_values(ascending=False); per=[]
    for f in imp.index[:14]:
        j=list(d.columns).index(f); o=X[:,j].copy(); r=[]
        for _ in range(3): X[:,j]=rng.permutation(o); r.append(ev(C[rf.predict_proba(X).argmax(1)]))
        X[:,j]=o; per.append(dict(feature=f,gini=float(imp[f]),**{k:float(np.mean([a[k] for a in r])) for k in r[0]},macro_f1_sd=float(np.std([a["macro_f1"] for a in r],ddof=1)))); print(per[-1],flush=True)
    dp=[int(t.get_depth()) for t in rf.estimators_]; lv=[int(t.get_n_leaves()) for t in rf.estimators_]
    save("rf_model_analysis.json",dict(base=base,trees=tr,permutation=per,depth=[min(dp),float(np.mean(dp)),max(dp)],leaves=[min(lv),float(np.mean(lv)),max(lv)]))
else:
    m=joblib.load(R/"Model/Isolation Forest/isolation_forest.joblib"); m=m.get("model",m.get("pipeline")) if isinstance(m,dict) else m
    print(type(m).__name__,flush=True); t=time.time(); s=-m.decision_function(d.astype(np.float32)); a=(y!="BENIGN").astype(int); print(time.time()-t,flush=True)
    fp,tp,_=roc_curve(a,s); pr,rc,th=precision_recall_curve(a,s); i=np.linspace(0,len(fp)-1,1500).astype(int); q=np.unique(np.linspace(0,len(rc)-1,1500).astype(int))
    f=2*pr*rc/np.maximum(pr+rc,1e-12); k=int(f[:-1].argmax())
    np.savez_compressed(O/"if_scores.npz",fpr=fp[i],tpr=tp[i],pr=pr[q],rc=rc[q],edges=np.linspace(s.min(),s.max(),61),hb=np.histogram(s[a==0],np.linspace(s.min(),s.max(),61))[0],ha=np.histogram(s[a==1],np.linspace(s.min(),s.max(),61))[0])
    ops=[]
    for x in(.001,.005,.01,.02,.05,.1,.2):
        c=np.quantile(s[a==0],1-x); h=s>c; ops.append(dict(fpr=x,recall=float(h[a==1].mean()),precision=float(a[h].mean())))
    h=s>0; save("if_model_analysis.json",dict(roc_auc=roc_auc_score(a,s),pr_auc=average_precision_score(a,s),cm=confusion_matrix(a,h).tolist(),best_f1_oracle=dict(f1=float(f[k]),precision=float(pr[k]),recall=float(rc[k])),ops=ops,median_score_by_label={l:float(np.median(s[y==l])) for l in np.unique(y)}))
    print((O/"if_model_analysis.json").read_text(encoding="utf-8"))
