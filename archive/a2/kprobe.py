import hashlib, collections, math, sys
def sha(b): return hashlib.sha256(b).hexdigest()
C = open('p330_unmodified_firmware.bin','rb').read()   # 97a727..
P = open('p330_from_official_updater.bin','rb').read()  # 39753e..
assert len(C)==len(P), (len(C),len(P))
n=len(C)
print(f"size={n} ({n/1048576:.2f} MiB)")
print("C sha256:", sha(C))
print("P sha256:", sha(P))
# effective keystream K where P = C xor K
K = bytes(a^b for a,b in zip(C,P))
print("K sha256:", sha(K))
# K statistics
from collections import Counter
c=Counter(K); top=c.most_common(8)
print("K distinct bytes:", len(c), " minval:", min(K), " maxval:", max(K))
print("K top8 (val:count):", [(hex(v),cnt) for v,cnt in top])
# byte entropy (bits/byte)
tot=len(K); ent=0.0
for v,cnt in c.items():
    p=cnt/tot; ent-=p*math.log2(p)
print("K byte-entropy: %.4f bits/byte (8.0 => uniform/AR, <7 => structured)"%ent)
# how many K bytes == 0? (where P==C)
z=c.get(0,0); print("K==0 bytes (C==P, unchanged):", z, f"({100*z/n:.3f}%)")
# periodicity tests: fraction of x where K[x]==K[x+p]
print("--- K self-periodicity (frac x with K[x]==K[x+p]) ---")
for p in [1,2,3,4,6,7,8,12,16,24,32,48,64,128,256,512]:
    same=sum(1 for x in range(n-p) if K[x]==K[x+p])
    print(f"  p={p:4d}: {100*same/(n-p):8.3f}%")
