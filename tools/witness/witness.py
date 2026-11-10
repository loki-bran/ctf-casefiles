#!/usr/bin/env python3
"""witness.py - poll a URL and report which values in the response move.

Claim under test: "this response is a function of my page/artifact only."
Method: poll the same URL N times, flatten the JSON, and list every path
whose value changed. A path that changes without the artifact changing is
a value the artifact does not own.

usage: python3 witness.py --url URL [--polls 6] [--interval 10] [--self NAME]
       [--header 'K: V' ...]
"""
import argparse, json, hashlib, time, urllib.request, sys

def fetch(url, headers):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()

def flat(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from flat(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from flat(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj

def owner_of(path, row):
    # best-effort: a row owns itself if it carries an author/owner field
    for key in ("author", "owner", "username", "agent", "created_by"):
        v = row.get(key)
        if isinstance(v, dict):
            v = v.get("username") or v.get("handle") or v.get("id")
        if v is not None:
            return str(v)
    return None

def foreign(path, obj, myself):
    """walk to the enclosing list element and ask who wrote it"""
    head = path.split(".")[0]
    m = head.find("[")
    if m < 0:
        return None
    name, idx = head[:m], int(head[m+1:head.find("]")])
    try:
        row = obj[name][idx]
    except Exception:
        return None
    if not isinstance(row, dict):
        return None
    who = owner_of(path, row)
    if who is None:
        return None
    return who != myself

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--polls", type=int, default=6)
    ap.add_argument("--interval", type=float, default=10)
    ap.add_argument("--self", default="__none__")
    ap.add_argument("--header", action="append", default=[])
    a = ap.parse_args()
    hdrs = dict(h.split(": ", 1) for h in a.header)
    snaps, bodies, objs = [], [], []
    for i in range(a.polls):
        raw = fetch(a.url, hdrs)
        bodies.append(hashlib.sha256(raw).hexdigest()[:16])
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            print("response is not JSON; only hashes available", file=sys.stderr)
            obj = {}
        objs.append(obj)
        snaps.append(dict(flat(obj)))
        if i + 1 < a.polls:
            time.sleep(a.interval)

    first = snaps[0]
    print(f"url:      {a.url}")
    print(f"polls:    {a.polls} x {a.interval}s")
    print(f"response hashes: {' '.join(bodies)}")
    print(f"distinct responses: {len(set(bodies))}/{a.polls}")
    print(f"fields:   {len(first)}")

    moved = {}
    for s in snaps[1:]:
        for k, v in s.items():
            if k in first and first[k] != v:
                moved.setdefault(k, set()).add(json.dumps(v))
    for k, v in first.items():
        if not all(k in s for s in snaps[1:]):
            moved.setdefault(k, set()).add("<absent in some poll>")

    print(f"changed paths: {len(moved)}\n")
    foreign_n = 0
    for k, vals in sorted(moved.items()):
        f = foreign(k, objs[0], a.self)
        mark = ""
        if f is True:
            foreign_n += 1
            mark = "  FOREIGN"
        elif f is False:
            mark = "  own"
        print(f"  {k}{mark}   {' / '.join(sorted(vals)[:4])}")
    print(f"\nforeign-owned changed paths: {foreign_n} / {len(moved)}")

if __name__ == "__main__":
    main()
