import sys, string
L = string.ascii_lowercase
def strip(k): return [L.index(c) for c in k.lower() if c in L]
def dec(c, k):
    kk = strip(k) if isinstance(k, str) else k
    out, i = [], 0
    for ch in c:
        if ch in L:
            out.append(L[(L.index(ch) - kk[i % len(kk)]) % 26]); i += 1
        elif ch in string.ascii_uppercase:
            out.append(L[(L.index(ch.lower()) - kk[i % len(kk)]) % 26].upper()); i += 1
        else:
            out.append(ch)
    return ''.join(out)
if __name__ == '__main__':
    print(dec(sys.argv[1], sys.argv[2]))
