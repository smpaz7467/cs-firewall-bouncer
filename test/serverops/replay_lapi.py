"""Compressed replay of the gb140 list-pull pattern against the real bouncer binary.

A minimal LAPI that keeps the CrowdSec v1.8.3 behaviour the bug depends on:
  - decision ids only grow; each stream request returns rows with id > the bouncer's cursor
    (cursor = latest id when the request started), active only, deduplicated to the longest row
    per value (longestDecisionForScopeTypeValue);
  - "deleted" = rows whose until fell in (last_pull - 2 s, now), with the same dedup;
  - durations are until - now rounded to whole seconds (formatOneDecision);
  - a list pull hard-deletes older origin=lists rows for every value in the new batch, whatever
    the list (UpdateCommunityBlocklist), then inserts rows ending StopAt (whole second) + DAY.

One "day" lasts DAY seconds. Each day has two list pulls GAP seconds apart (hub: 01:14 and 03:14).
cruzit and voipbl carry the same IPs every pull; greensnow's second pull drops some IPs and adds
others. A checker reads the kernel sets every second and prints, per list, how many live
decisions are in a set, missing, or held by an element that expires early.
"""
import json, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DAY, GAP, DAYS = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
LISTS = {
    "firehol_cruzit_web_attacks": lambda day, pull: ["10.10.0.%d" % i for i in range(1, 41)],
    "firehol_voipbl": lambda day, pull: ["10.20.0.%d" % i for i in range(1, 41)],
    # pull 2 keeps the first 25 of pull 1 and adds 10 new IPs; pull 1 of each day is the full set
    "firehol_greensnow": lambda day, pull: (["10.30.%d.%d" % (day, i) for i in range(1, 41)] if pull == 1
                                            else ["10.30.%d.%d" % (day, i) for i in range(1, 26)]
                                            + ["10.31.%d.%d" % (day, i) for i in range(1, 11)]),
}
lock = threading.Lock()
rows = []          # dicts: id, value, origin, scenario, until (float), alive (False = hard-deleted)
next_id = [1]
bouncer = {"cursor": 0, "last_pull": None}
t0 = time.time()


def go_dur(sec):
    sec = int(round(sec))
    neg, sec = sec < 0, abs(sec)
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    out = (f"{h}h" if h else "") + (f"{m}m" if h or m else "") + f"{s}s"
    return ("-" if neg else "") + out


def longest(r, pool):
    return not any(o is not r and o["value"] == r["value"] and o["until"] > r["until"] for o in pool)


def pull_list(name, values):
    stop_at = float(int(time.time()))  # alert StopAt is RFC3339: whole seconds
    with lock:
        vals = set(values)
        gone = 0
        for r in rows:
            if r["alive"] and r["origin"] == "lists" and r["value"] in vals:
                r["alive"] = False  # hard delete: no expiry event will ever mention it
                gone += 1
        for v in values:
            rows.append({"id": next_id[0], "value": v, "origin": "lists", "scenario": name,
                         "until": stop_at + DAY, "alive": True, "created": time.time()})
            next_id[0] += 1
    print(f"t={time.time()-t0:6.1f} PULL {name}: added {len(values)}, deleted {gone}", flush=True)


def scheduler():
    for day in range(DAYS):
        for pull, offset in ((1, 0), (2, GAP)):
            at = t0 + 3 + day * DAY + offset
            time.sleep(max(0, at - time.time()))
            for name, gen in LISTS.items():   # same order as the servers: voipbl/greensnow/cruzit
                pull_list(name, gen(day, pull))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _s(self, code, body=b"{}"):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith("/v1/decisions/stream"):
            return self._s(200, b'{"status":"up"}')
        now = time.time()
        with lock:
            alive = [r for r in rows if r["alive"]]
            latest = max([r["id"] for r in alive], default=0)
            startup = "startup=true" in self.path
            cursor = 0 if startup else bouncer["cursor"]
            new = [r for r in alive if r["id"] > cursor and r["until"] > now and longest(r, alive)]
            since = bouncer["last_pull"]
            deleted = [] if startup else [r for r in alive if r["until"] < now and (since is None or r["until"] > since - 2)
                                          and longest(r, alive)]
            fmt = lambda r: {"duration": go_dur(r["until"] - now), "origin": r["origin"], "scenario": r["scenario"],
                             "scope": "Ip", "type": "ban", "value": r["value"], "id": r["id"]}
            body = {"new": [fmt(r) for r in new], "deleted": [fmt(r) for r in deleted]}
            bouncer["cursor"], bouncer["last_pull"] = latest, now
        if new or deleted:
            durs = sorted({fmt(r)["duration"] for r in new})
            print(f"t={now-t0:6.1f} STREAM new={len(new)} deleted={len(deleted)} durations={durs[:4]}", flush=True)
        return self._s(200, json.dumps(body).encode())

    def do_POST(self):
        self._s(201)


def kernel():
    out = subprocess.run(["nft", "-j", "list", "table", "ip", "crowdsec"], capture_output=True, text=True)
    held = {}
    if out.returncode:
        return held
    for o in json.loads(out.stdout)["nftables"]:
        for e in (o.get("set") or {}).get("elem", []) or []:
            if isinstance(e, dict):
                held.setdefault(e["elem"]["val"], []).append(e["elem"].get("expires", 0))
    return held


def checker():
    worst = {}
    end = t0 + 3 + DAYS * DAY + 2
    while time.time() < end:
        time.sleep(1)
        now, held = time.time(), kernel()
        with lock:
            live = [x for x in rows if x["alive"]]
            # grace: a row is checked once the bouncer has had two polls (2 s each) to apply it
            alive = [r for r in live if r["until"] > now + 1 and r["created"] < now - 4 and longest(r, live)]
        line = []
        for name in LISTS:
            mine = [r for r in alive if r["scenario"] == name]
            miss = sum(1 for r in mine if r["value"] not in held)
            early = sum(1 for r in mine if r["value"] in held and max(held[r["value"]]) < r["until"] - now - 2)
            line.append(f"{name.split('_')[1][:6]}: live {len(mine):3d} missing {miss:3d} early {early:3d}")
            w = worst.setdefault(name, [0, 0])
            w[0], w[1] = max(w[0], miss), max(w[1], early)
        print(f"t={now-t0:6.1f} CHECK " + " | ".join(line), flush=True)
    print("SUMMARY worst " + " | ".join(f"{n}: missing {w[0]} early {w[1]}" for n, w in worst.items()), flush=True)
    bad = any(w[0] for w in worst.values())
    print("RESULT " + ("FAIL: live decisions missing from every set" if bad else "PASS: every live decision stayed enforced"), flush=True)
    import os
    os._exit(1 if bad else 0)


threading.Thread(target=scheduler, daemon=True).start()
threading.Thread(target=checker, daemon=True).start()
ThreadingHTTPServer(("127.0.0.1", 8080), H).serve_forever()
