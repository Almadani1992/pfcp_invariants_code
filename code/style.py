import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
plt.rcParams.update({
    'font.family':'serif','font.serif':['Liberation Serif','DejaVu Serif'],'mathtext.fontset':'stix',
    'font.size':8,'axes.titlesize':8,'axes.labelsize':8,'xtick.labelsize':7.5,'ytick.labelsize':7.5,'legend.fontsize':7,
    'axes.linewidth':0.8,'axes.edgecolor':'black','xtick.direction':'in','ytick.direction':'in','xtick.top':True,'ytick.right':True,
    'xtick.major.size':3,'ytick.major.size':3,'axes.grid':False,'hatch.linewidth':0.5,'hatch.color':'black',
    'legend.frameon':True,'legend.fancybox':False,'legend.edgecolor':'black','legend.framealpha':1.0,
    'pdf.fonttype':42,'savefig.bbox':'tight','savefig.pad_inches':0.02,'lines.linewidth':1.3,'lines.markersize':4.5})
FULL,COL=7.16,3.45
HB=[('#2E9AFE','xxx'),('#F21D1D','///'),('#B04DF5','---'),('#FFFF33','\\\\\\'),('#4CC93A','xx'),('#FF9F1C','...')]
ML=['#0072BD','#D95319','#EDB120','#7E2F8E','#77AC30','#4DBEEE','#A2142F']
FIG=_os.path.join(ROOT, 'figs') + '/'
def save(fig,n):
    import shutil
    fig.savefig(FIG+n+'.pdf'); fig.savefig(FIG+n+'.png',dpi=220); plt.close(fig)
    shutil.copy(FIG+n+'.pdf',_os.path.join(ROOT, 'paper', 'figs') + '/'+n+'.pdf')
def leg(ax,**kw): return ax.legend(handlelength=1.6,borderpad=0.4,labelspacing=0.3,**kw)
