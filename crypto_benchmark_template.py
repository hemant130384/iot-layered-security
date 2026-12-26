"""AEAD benchmark harness.

AES-GCM is implemented using cryptography. Ascon is intentionally an adapter placeholder:
connect a library that explicitly implements the final NIST SP 800-232 Ascon-AEAD128
specification. Do NOT substitute a pre-standard Ascon-128 implementation and label it
NIST Ascon-AEAD128.
"""
import argparse, os, statistics, time, json, tracemalloc
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PAYLOADS=(32,64,128,256,512,1024)

def measure_aes(payload_size, repeats):
    key=os.urandom(16); aes=AESGCM(key); pt=os.urandom(payload_size); aad=b'LASEC-IoT benchmark v1'
    samples=[]
    for i in range(repeats+5):
        nonce=os.urandom(12); t0=time.perf_counter_ns(); ct=aes.encrypt(nonce,pt,aad); aes.decrypt(nonce,ct,aad); dt=(time.perf_counter_ns()-t0)/1e6
        if i>=5: samples.append(dt)
    return {'algorithm':'AES-128-GCM','payload_bytes':payload_size,'repeats':repeats,'median_roundtrip_ms':statistics.median(samples),'iqr_roundtrip_ms':statistics.quantiles(samples,n=4)[2]-statistics.quantiles(samples,n=4)[0],'ciphertext_bytes':len(ct),'status':'measured'}

def main():
    p=argparse.ArgumentParser(); p.add_argument('--repeats',type=int,default=100); p.add_argument('--out',default='crypto_benchmark.json'); a=p.parse_args()
    if a.repeats<30: raise SystemExit('Use at least 30 repeats for the reported benchmark.')
    rows=[measure_aes(n,a.repeats) for n in PAYLOADS]
    rows.append({'algorithm':'Ascon-AEAD128','status':'NOT_RUN','reason':'Connect and validate a library implementing final NIST SP 800-232 before benchmarking.'})
    with open(a.out,'w') as f: json.dump(rows,f,indent=2)
    print(f'Wrote {a.out}; Ascon is explicitly marked NOT_RUN.')
if __name__=='__main__': main()
