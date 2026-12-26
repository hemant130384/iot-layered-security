"""Edge-IIoTset multiclass/binary IDS baseline runner for Paper 1.

This script trains classical ML baselines on a user-supplied Edge-IIoTset CSV.
It does not measure cryptographic energy or hardware power. Use a group/time
split when reliable capture/session identifiers are available; random split is
provided only as a documented fallback.
"""
import argparse, hashlib, json, os, time
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, balanced_accuracy_score,
    classification_report, confusion_matrix, f1_score, precision_recall_fscore_support,
    average_precision_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

ID_TOKENS = ('src ip','dst ip','source ip','destination ip','timestamp','flow id','srcport','dstport','src_host','dst_host','source_host','destination_host','mac_addr','src_mac','dst_mac')
TARGET_ALIASES = {'attack_label','attack_type','label','class','category','binary_label'}

def sha256(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1024*1024), b''): h.update(b)
    return h.hexdigest()

def evaluate(y_true, y_pred, proba, labels):
    rep=classification_report(y_true,y_pred,labels=labels,output_dict=True,zero_division=0)
    cm=confusion_matrix(y_true,y_pred,labels=labels)
    # One-vs-rest FPR per class: FP/(FP+TN).
    fpr={}
    for i,label in enumerate(labels):
        tp=cm[i,i]; fn=cm[i,:].sum()-tp; fp=cm[:,i].sum()-tp
        tn=cm.sum()-tp-fn-fp
        fpr[str(label)]=float(fp/(fp+tn)) if fp+tn else 0.0
    out={'accuracy':float(accuracy_score(y_true,y_pred)),
         'macro_f1':float(f1_score(y_true,y_pred,average='macro')),
         'weighted_f1':float(f1_score(y_true,y_pred,average='weighted')),
         'balanced_accuracy':float(balanced_accuracy_score(y_true,y_pred)),
         'classification_report':rep,'confusion_matrix':cm.tolist(),'per_class_fpr':fpr}
    try:
        out['macro_ovr_roc_auc']=float(roc_auc_score(y_true,proba,labels=labels,multi_class='ovr',average='macro'))
    except Exception: out['macro_ovr_roc_auc']=None
    try:
        out['macro_ovr_pr_auc']=float(np.mean([average_precision_score((np.asarray(y_true)==c).astype(int),proba[:,i]) for i,c in enumerate(labels)]))
    except Exception: out['macro_ovr_pr_auc']=None
    return out

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--csv',required=True); p.add_argument('--label_col',default='Attack_type')
    p.add_argument('--out',default='results_paper1'); p.add_argument('--seed',type=int,default=42)
    p.add_argument('--sample_frac',type=float,default=1.0); p.add_argument('--binary',action='store_true',help='Map Normal to benign and all other labels to attack')
    p.add_argument('--drop_columns',default='',help='Comma-separated additional columns to exclude')
    a=p.parse_args(); os.makedirs(a.out,exist_ok=True)
    df=pd.read_csv(a.csv,low_memory=False); df.columns=[str(c).strip() for c in df.columns]
    if a.label_col not in df: raise ValueError(f"Missing label column {a.label_col!r}; found {list(df.columns)}")
    df=df.replace([np.inf,-np.inf],np.nan).dropna(subset=[a.label_col]).copy()
    df[a.label_col]=df[a.label_col].astype(str).str.strip()
    if a.binary:
        df[a.label_col]=np.where(df[a.label_col].str.lower().isin(['normal','benign']), 'Benign','Attack')
    if a.sample_frac<=0 or a.sample_frac>1: raise ValueError('--sample_frac must be in (0,1]')
    if a.sample_frac<1: df=df.groupby(a.label_col,group_keys=False).sample(frac=a.sample_frac,random_state=a.seed)
    labels=sorted(df[a.label_col].unique())
    if len(labels)<2: raise ValueError('At least two label classes are required')
    # Prevent target leakage: Edge-IIoTset can contain both binary Attack_label and multiclass Attack_type.
    excluded={a.label_col}
    for c in df.columns:
        norm=c.strip().lower().replace(' ','_')
        if (norm in TARGET_ALIASES and c != a.label_col) or any(t in c.lower() for t in ID_TOKENS):
            excluded.add(c)
    excluded.update(x.strip() for x in a.drop_columns.split(',') if x.strip())
    X=df.drop(columns=list(excluded),errors='ignore')
    # Drop constant and wholly empty columns.
    X=X.loc[:,X.nunique(dropna=True)>1]
    if X.shape[1]==0: raise ValueError('No usable feature columns remain after exclusions')
    num=X.select_dtypes(include=np.number).columns.tolist(); cat=[c for c in X if c not in num]
    y=df[a.label_col]
    Xtr,Xtmp,ytr,ytmp=train_test_split(X,y,test_size=.4,random_state=a.seed,stratify=y)
    Xv,Xte,yv,yte=train_test_split(Xtmp,ytmp,test_size=.5,random_state=a.seed,stratify=ytmp)
    def make_preprocessor():
        return ColumnTransformer([('num',Pipeline([('impute',SimpleImputer(strategy='median')),('scale',StandardScaler())]),num),
          ('cat',Pipeline([('impute',SimpleImputer(strategy='most_frequent')),('onehot',OneHotEncoder(handle_unknown='ignore'))]),cat)])
    models={'logistic_regression':LogisticRegression(max_iter=2000,class_weight='balanced'),
      'random_forest':RandomForestClassifier(n_estimators=300,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=-1,random_state=a.seed),
      'extra_trees':ExtraTreesClassifier(n_estimators=300,min_samples_leaf=2,class_weight='balanced',n_jobs=-1,random_state=a.seed)}
    fitted={}; val_f1={}; results={};
    for name,model in models.items():
        pipe=Pipeline([('prep',make_preprocessor()),('model',model)]); pipe.fit(Xtr,ytr); fitted[name]=pipe
        val_f1[name]=float(f1_score(yv,pipe.predict(Xv),average='macro'))
        t0=time.perf_counter(); pred=pipe.predict(Xte); proba=pipe.predict_proba(Xte); elapsed=(time.perf_counter()-t0)/len(Xte)*1000
        results[name]=evaluate(yte,pred,proba,list(pipe.named_steps['model'].classes_)); results[name]['validation_macro_f1']=val_f1[name]; results[name]['test_inference_ms_per_row_including_probability']=elapsed
    names=list(fitted); w=np.array([max(0,val_f1[n]) for n in names]); w=w/w.sum() if w.sum() else np.ones(len(names))/len(names)
    classes=list(fitted[names[0]].named_steps['model'].classes_)
    probs=[fitted[n].predict_proba(Xte) for n in names]
    ens=sum(wi*pi for wi,pi in zip(w,probs)); pred=np.asarray(classes)[ens.argmax(axis=1)]
    results['validation_weighted_ensemble']=evaluate(yte,pred,ens,classes)
    results['validation_weighted_ensemble']['weights']={n:float(v) for n,v in zip(names,w)}
    with open(os.path.join(a.out,'metrics.json'),'w') as f: json.dump(results,f,indent=2)
    audit={'input_file':os.path.abspath(a.csv),'sha256':sha256(a.csv),'rows_used':int(len(df)),
      'feature_count':int(X.shape[1]),'label_column':a.label_col,'binary_mode':a.binary,
      'class_counts':y.value_counts().to_dict(),'excluded_columns':sorted(excluded),
      'excluded_target_aliases':[c for c in sorted(excluded) if c.strip().lower().replace(' ','_') in TARGET_ALIASES],
      'train_validation_test_rows':[len(Xtr),len(Xv),len(Xte)],'seed':a.seed,
      'split':'stratified random 60/20/20; not group/time-aware; correlated-flow leakage remains possible',
      'limitations':['No SHAP/explanation stability in this script','No cryptographic energy or device-power measurement',
      'No hardware-specific inference/energy benchmark','Dataset source/version and licence should be recorded by researcher']}
    with open(os.path.join(a.out,'dataset_audit.json'),'w') as f: json.dump(audit,f,indent=2)
    pd.DataFrame({'true_label':np.asarray(yte),'predicted_label':pred}).to_csv(os.path.join(a.out,'test_predictions.csv'),index=False)
    print('Paper 1 IDS baseline completed. Review audit and limitations before reporting results.')
if __name__=='__main__': main()
