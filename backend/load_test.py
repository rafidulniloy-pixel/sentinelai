#!/usr/bin/env python3
"""
load_test.py - how many events per second does the ingest door accept?

    python load_test.py --url http://localhost:8000 --key $INGEST_API_KEY --events 20000 --batch 200 --workers 4

Sends harmless normal-looking events (marked demo) in the ingest schema. Reports events/sec and
request time (median / p95). This measures the WHOLE path over HTTP on your machine: quote it as
"measured on <machine>, <date>", never as a general figure.
NOTE: ingest_guard rate-limits to 20 requests/s per key (burst 40). With big batches that is
enough for thousands of events/s; if the test reports 429s, lower --workers.
"""
import argparse
import os
import random
import statistics
import sys
import threading
import time
import urllib.error
from datetime import datetime, timedelta

from replay import post_json


def make_events(n, seed=1):
    rnd = random.Random(seed)
    base = datetime(2026, 10, 26, 11, 0, 0)
    out = []
    for i in range(n):
        u = rnd.randint(1, 500)
        out.append({"event_time": (base + timedelta(milliseconds=i * 20)).strftime("%Y-%m-%d %H:%M:%S"),
                    "source_ip": f"10.1.{u // 250}.{u % 250 + 1}", "username": f"load{u}",
                    "event_type": "login", "status": "success", "port": None, "country": "BD",
                    "password_sig": f"pw{u}", "demo": True, "source": "load_test"})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--key", default=os.environ.get("INGEST_API_KEY", ""))
    ap.add_argument("--events", type=int, default=10000)
    ap.add_argument("--batch", type=int, default=200)
    ap.add_argument("--workers", type=int, default=2)
    a = ap.parse_args(argv)

    chunks = [m for m in (make_events(a.events)[i:i + a.batch] for i in range(0, a.events, a.batch))]
    it, lock, times, failures = iter(chunks), threading.Lock(), [], []

    def worker():
        while True:
            with lock:
                chunk = next(it, None)
            if chunk is None:
                return
            t0 = time.perf_counter()
            try:
                post_json(a.url.rstrip("/") + "/ingest/stream", {"events": chunk}, a.key, timeout=30)
                with lock:
                    times.append(time.perf_counter() - t0)
            except (urllib.error.URLError, urllib.error.HTTPError) as e:
                with lock:
                    failures.append(str(e))

    start = time.perf_counter()
    ts = [threading.Thread(target=worker) for _ in range(a.workers)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    wall = time.perf_counter() - start
    times.sort()
    print(f"requests ok: {len(times)}  failed: {len(failures)}")
    if failures:
        print("first failure:", failures[0])
    if times:
        ok = sum(len(c) for c in chunks[:len(times)])
        print(f"events/sec: {ok / wall:.0f}   (~{ok} events in {wall:.2f}s)")
        print(f"request time ms  median {statistics.median(times)*1000:.1f}   "
              f"p95 {times[min(len(times)-1, int(0.95*len(times)))]*1000:.1f}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
