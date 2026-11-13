import base64, itertools
import pathlib, sys
# input: cryptopals 6.txt. Look next to cwd, then data/ (repo layout).
_cands = [pathlib.Path(sys.argv[1])] if len(sys.argv) > 1 else []
_cands += [pathlib.Path("6.txt"), pathlib.Path("data/6.txt"),
           pathlib.Path(__file__).resolve().parent.parent / "data" / "6.txt"]
_src = next((c for c in _cands if c.exists()), None)
if _src is None:
    sys.exit("6.txt not found; pass it as argv[1] or keep it in data/")
data=base64.b64decode(_src.read_text())
def ham(a,b): return sum(bin(x^y).count("1") for x,y in zip(a,b))
scores=[]
for ks in range(2,41):
    chunks=[data[i*ks:(i+1)*ks] for i in range(4) if len(data[i*ks:(i+1)*ks])==ks]
    if len(chunks)<2: continue
    ds=[ham(chunks[i],chunks[j])/ks for i,j in itertools.combinations(range(len(chunks)),2)]
    scores.append((sum(ds)/len(ds),ks))
scores.sort()
print("top keysizes:",[(round(s,2),k) for s,k in scores[:6]])
FREQ=[0]*256
for ch,w in zip(" etaoinshrdlcumwfgypbvkjxqz",[13,12,11,10,9,8,7,6,5,4,4,3,3,3,2,2,2,2,2,1,1,1,1,1,1,1,1]):
    FREQ[ord(ch)]=w
for ch in "ETAOINSHRDLU": FREQ[ord(ch)]=FREQ[ord(ch.lower())]+1
def score(bs):
    s=0
    for b in bs:
        if b in (9,10,13): s+=1
        elif 32<=b<127: s+=FREQ[b]
        else: s-=5
    return s
def single(bs):
    best=None
    for k in range(256):
        p=bytes(b^k for b in bs); sc=score(p)
        if best is None or sc>best[0]: best=(sc,k,p)
    return best
def breakit(ks):
    blocks=[data[i:i+ks] for i in range(0,len(data),ks)]
    key=bytearray()
    for c in range(ks):
        col=bytes(b[c] for b in blocks if len(b)>c)
        key.append(single(col)[1])
    return bytes(key)
# No printability gate. Ranked by normalised Hamming distance; printability is
# shown as a flag only, because it cannot separate a true key from junk that
# happens to print (see "The gate isn't the filter" in the case file).
for _,ks in scores[:8]:
    k=breakit(ks)
    p=bytes(data[i]^k[i%len(k)] for i in range(len(data)))
    printable=sum(1 for b in p if 32<=b<127 or b in (9,10,13))/len(p)
    print("ks",ks,"key",k,"printable",round(printable,3))
    # escape everything outside printable ASCII, so the output is plain text
    # a case file can quote and a control can compare byte for byte.
    def esc(bs):
        out=[]
        for ch in bs[:100]:
            if 32<=ch<127: out.append(chr(ch))
            elif ch==10: out.append("\\n")
            elif ch==13: out.append("\\r")
            elif ch==9: out.append("\\t")
            else: out.append("\\x%02x"%ch)
        return "".join(out)
    print("   preview:",esc(p))
print("pick: ks",scores[0][1],"on lowest normalised distance",round(scores[0][0],3))
