import base64, itertools
import pathlib, sys
# input: cryptopals 6.txt. Look next to cwd, then data/ (repo layout).
_args = [a for a in sys.argv[1:] if not a.startswith("--")]
_want_columns = "--columns" in sys.argv
_cands = [pathlib.Path(_args[0])] if _args else []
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
# Language score only. A byte in the table earns its English weight; a byte not
# in the table earns 0. No penalty for a byte outside 32..126, because that is a
# display property, not a language one (see "The gate isn't the filter" below).
FREQ=[0]*256
for ch,w in zip(" etaoinshrdlcumwfgypbvkjxqz",[13,12,11,10,9,8,7,6,5,4,4,3,3,3,2,2,2,2,2,1,1,1,1,1,1,1,1]):
    FREQ[ord(ch)]=w
for ch in "ETAOINSHRDLU": FREQ[ord(ch)]=FREQ[ord(ch.lower())]+1
def score(bs):
    return sum(FREQ[b] for b in bs)
def ranked(bs):
    out=[]
    for k in range(256):
        p=bytes(b^k for b in bs); out.append((score(p),k,p))
    out.sort(key=lambda t:(-t[0],t[1]))
    return out
def single(bs):
    return ranked(bs)[0]
def columns(ks):
    blocks=[data[i:i+ks] for i in range(0,len(data),ks)]
    return [bytes(b[c] for b in blocks if len(b)>c) for c in range(ks)]
def breakit(ks):
    return bytes(single(col)[1] for col in columns(ks))
# No printability gate.
# With --columns the program prints only the per-column table, so the case file
# can show the summary and the decision without printing the summary twice.
if not _want_columns:
    print("top keysizes:",[(round(s,2),k) for s,k in scores[:6]])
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
else:
    # The judgement the whole break rests on, one line per column: the key byte
    # the language score picks, its score, the next best key byte, and the gap.
    ks=scores[0][1]
    print("column picks for ks",ks,"- key byte 'c', score, next key byte, score, gap")
    for c,col in enumerate(columns(ks)):
        r=ranked(col)
        best,runner=r[0],r[1]
        print("col %2d  %5s %4d  %5s %4d  +%d" %
              (c, repr(chr(best[1])), best[0], repr(chr(runner[1])), runner[0],
               best[0]-runner[0]))
    print("the 29 picks, read down the first column, are the key in step 3")
