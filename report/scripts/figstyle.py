"""Kiểu chung cho mọi hình của báo cáo: khổ 15,5 cm, chữ 8-9 pt đúng cỡ in, số theo kiểu Việt Nam."""
import sys
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
R=Path(__file__).resolve().parents[2]; EV=R/"report/evidence"; OUT=R/"report/assets/figures"; OUT.mkdir(parents=True,exist_ok=True)
RF,DT,LR,IF="#257de0","#f47230","#00b894","#6a4ce2"; BEN,ATT="#257de0","#dc3c3d"
INK,INK2,GRID,AXIS="#191919","#555555","#e7e7e7","#c2c2c2"; CM=1/2.54
plt.rcParams.update({"font.family":"Arial","font.size":8.5,"axes.titlesize":9,"axes.titleweight":"bold","axes.labelsize":8.5,"axes.labelcolor":INK2,"text.color":INK,"xtick.color":INK2,"ytick.color":INK,"xtick.labelsize":8,"ytick.labelsize":8,"axes.edgecolor":AXIS,"axes.linewidth":.8,"axes.spines.top":False,"axes.spines.right":False,"axes.grid":True,"grid.color":GRID,"grid.linewidth":.6,"axes.axisbelow":True,"xtick.major.size":0,"ytick.major.size":0,"legend.frameon":False,"legend.fontsize":8.5,"savefig.dpi":300,"lines.linewidth":1.8,"lines.solid_capstyle":"round"})
def vn(x,d=0): return f"{x:,.{d}f}".replace(",","_").replace(".",",").replace("_",".")
def pct(x,d=2): return vn(100*x,d)+"%"
def fig(h,w=15.5,**k): return plt.subplots(figsize=(w*CM,h*CM),layout="constrained",**k)
def save(f,n): f.savefig(OUT/f"{n}.png",facecolor="white"); plt.close(f); print(n)
def bars(ax,y,x,c,h=.6,**k): return ax.barh(y,x,height=h,color=c,**k)
class Dia:
    """Sơ đồ vẽ theo đơn vị cm; kiểm tra chữ không tràn khỏi hộp."""
    def __init__(s,h,w=15.5): s.f=plt.figure(figsize=(w*CM,h*CM)); s.a=s.f.add_axes([0,0,1,1]); s.a.set(xlim=(0,w),ylim=(0,h)); s.a.axis("off"); s.a.grid(False); s.b=[]
    def box(s,x,y,w,h,t,fc="#eef4fd",ec="#257de0",fs=8.5,b=False,c=INK,ls="-",r=.12,va="center",ha="center",lw=1):
        s.a.add_patch(FancyBboxPatch((x+.06,y+.06),w-.12,h-.12,boxstyle=f"round,pad=0.06,rounding_size={r}",fc=fc,ec=ec,lw=lw,ls=ls,zorder=2))
        if t:
            tx={"center":x+w/2,"left":x+.2}[ha]; ty={"center":y+h/2,"top":y+h-.2}[va]
            s.b.append((s.a.text(tx,ty,t,ha=ha,va=va,fontsize=fs,fontweight="bold" if b else "normal",color=c,linespacing=1.25,zorder=4),(x,y,w,h)))
    def txt(s,x,y,t,fs=8,c=INK2,ha="center",va="center",b=False,it=False,bg=False): return s.a.text(x,y,t,fontsize=fs,color=c,ha=ha,va=va,fontweight="bold" if b else "normal",fontstyle="italic" if it else "normal",linespacing=1.25,zorder=5,bbox=dict(fc="white",ec="none",pad=1) if bg else None)
    def arr(s,p,q,c="#666666",lw=1.2,ls="-",st="-|>",cs=None): s.a.annotate("",xy=q,xytext=p,arrowprops=dict(arrowstyle=st,color=c,lw=lw,ls=ls,shrinkA=0,shrinkB=0,mutation_scale=9,connectionstyle=cs),zorder=3)
    def save(s,n):
        s.f.canvas.draw(); inv=s.a.transData.inverted()
        for t,(x,y,w,h) in s.b:
            e=t.get_window_extent(); (a,b),(c,d)=inv.transform((e.x0,e.y0)),inv.transform((e.x1,e.y1))
            if a<x+.05 or b<y+.03 or c>x+w-.05 or d>y+h-.03: print("  !! CHỮ TRÀN HỘP",n,repr(t.get_text()[:40]),f"rộng {c-a:.2f}/{w} cao {d-b:.2f}/{h}")
        s.f.savefig(OUT/f"{n}.png",facecolor="white"); plt.close(s.f); print(n)
