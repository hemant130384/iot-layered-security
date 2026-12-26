"""Audit CSV files from Edge-IIoTset or another labelled IoT traffic dataset."""
import argparse, glob, json, hashlib, os
import pandas as pd

def sha256(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def main():
    p=argparse.ArgumentParser(); p.add_argument('--data_dir',required=True); p.add_argument('--label_col',default='Attack_type'); p.add_argument('--out',default='edge_iiot_audit.json'); a=p.parse_args()
    files=glob.glob(os.path.join(a.data_dir,'**','*.csv'),recursive=True)
    if not files: raise SystemExit('No CSV files found')
    out={'files':[],'combined_rows':0}
    for f in files:
        df=pd.read_csv(f,low_memory=False)
        out['files'].append({'file':os.path.basename(f),'sha256':sha256(f),'rows':len(df),'columns':list(map(str,df.columns)),'missing_cells':int(df.isna().sum().sum()),'duplicate_rows':int(df.duplicated().sum())})
        out['combined_rows']+=len(df)
        if a.label_col in df:
            out['files'][-1]['label_counts']=df[a.label_col].astype(str).value_counts(dropna=False).to_dict()
    with open(a.out,'w') as f: json.dump(out,f,indent=2)
    print(f'Wrote audit: {a.out}')
if __name__=='__main__': main()
