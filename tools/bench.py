"""Performance measurements for TARA's authorization path.

Measures, on a fresh temporary TARA instance (no server, no network, no AI risk agent):
  - authorize() latency for an allowed action and for one that needs approval
  - consume() latency for an approved, execution-bound grant
  - the full approve round trip (authorize -> code -> wait -> consume)
  - throughput of authorize() under concurrent callers
  - audit-log verification speed
  - MCP gateway overhead: a tool call through the gateway vs directly to the same server

    python tools/bench.py                 # prints a Markdown report
    python tools/bench.py --json out.json # also writes raw numbers
"""
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tara"))

import core  # noqa: E402
import mcp_gateway  # noqa: E402

HOME = os.path.expanduser("~").replace("\\", "/")
WS = f"{HOME}/agent-workspace"
FAKE = os.path.join(ROOT, "tests", "fake_mcp_server.py")


def stats(samples_ms):
    s = sorted(samples_ms)
    return {"n": len(s), "median_ms": round(statistics.median(s), 3),
            "p95_ms": round(s[int(0.95 * (len(s) - 1))], 3), "max_ms": round(s[-1], 3)}


def timed(fn, n):
    out = []
    for i in range(n):
        t = time.perf_counter()
        fn(i)
        out.append((time.perf_counter() - t) * 1000)
    return stats(out)


def fresh():
    tmp = tempfile.mkdtemp()
    return core.TaraCore(audit_path=os.path.join(tmp, "audit.jsonl"), secrets_dir=tmp), tmp


def main():
    res = {}
    c, tmp = fresh()
    res["authorize_allow"] = timed(lambda i: c.authorize("j", "s", "a", "Read", {"file_path": f"{WS}/f{i}.txt"}, cwd=WS), 500)
    res["authorize_needs_approval"] = timed(
        lambda i: c.authorize("j", "s", "a", "Write", {"file_path": f"{tmp}/w{i}.txt", "content": "x"}, cwd=WS), 300)

    def approved_grant(job, session, inp):
        """Each request gets its own job id, so approval targets exactly this request even if
        a fixed test code (secrets/test_code.txt) makes every code identical."""
        r = c.authorize(job, session, "a", "Write", inp, cwd=WS)
        code = next(x["code"] for x in c.snapshot() if x["request_id"] == r["request_id"])
        assert c.approve_code(code, job_id=job)["ok"]
        g = c.wait(r["request_id"], 1)["grant"]
        assert g, "approval did not produce a grant"
        return g

    grants = [(approved_grant(f"g{i}", "s2", {"file_path": f"{tmp}/g{i}.txt", "content": "x"}),
               {"file_path": f"{tmp}/g{i}.txt", "content": "x"}) for i in range(300)]

    def consume_ok(i):
        assert c.consume(grants[i][0], "s2", "Write", grants[i][1])["ok"]
    res["consume_execution_bound"] = timed(consume_ok, 300)

    def round_trip(i):
        inp = {"file_path": f"{tmp}/rt{i}.txt", "content": "x"}
        assert c.consume(approved_grant(f"rt{i}", "s3", inp), "s3", "Write", inp)["ok"]
    res["approve_round_trip_machine_time"] = timed(round_trip, 200)

    c2, _ = fresh()
    threads, per = 8, 250
    barrier = threading.Barrier(threads)

    def worker(k):
        barrier.wait()
        for i in range(per):
            c2.authorize("j", f"s{k}", "a", "Read", {"file_path": f"{WS}/t{k}-{i}.txt"}, cwd=WS)
    t0 = time.perf_counter()
    ts = [threading.Thread(target=worker, args=(k,)) for k in range(threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    dt = time.perf_counter() - t0
    res["concurrent_authorize"] = {"threads": threads, "requests": threads * per,
                                   "seconds": round(dt, 3), "per_second": round(threads * per / dt, 1)}

    t0 = time.perf_counter()
    ok, n, _ = core.verify_audit(c.audit.path, c.signer.public_hex(), require_signed=True)
    dt = time.perf_counter() - t0
    res["audit_verify"] = {"entries": n, "ok": ok, "seconds": round(dt, 3), "entries_per_second": round(n / dt, 1)}

    res["mcp_gateway"] = gateway_overhead(tmp)
    res["environment"] = {"python": platform.python_version(), "platform": platform.platform(),
                          "machine": platform.machine(), "processor": platform.processor(),
                          "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    for x in (c, c2):
        x.audit._writer.close()
    return res


def gateway_overhead(tmp, n=200):
    """Round trip of a tools/call to the fake MCP server: directly vs through the gateway (in-process
    TaraCore, allow rule). The difference is the gateway's authorization overhead."""
    log = os.path.join(tmp, "calls.jsonl")
    msg = lambda i: json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call",  # noqa: E731
                                "params": {"name": "read_file", "arguments": {"path": f"f{i}"}}})
    p = subprocess.Popen([sys.executable, FAKE, log], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         text=True, bufsize=1)
    direct = []
    for i in range(n):
        t = time.perf_counter()
        p.stdin.write(msg(i) + "\n")
        p.stdin.flush()
        p.stdout.readline()
        direct.append((time.perf_counter() - t) * 1000)
    p.stdin.close()
    p.wait()

    pol = os.path.join(tmp, "gw_policy.yaml")
    import yaml
    with open(os.path.join(ROOT, "policy.yaml"), encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    doc["rules"].insert(0, {"name": "bench read", "tools": ["mcp__fake__read_*"], "decision": "allow"})
    with open(pol, "w", encoding="utf-8") as f:
        yaml.safe_dump(doc, f)
    gtmp = tempfile.mkdtemp()
    c = core.TaraCore(policy_path=pol, audit_path=os.path.join(gtmp, "audit.jsonl"), secrets_dir=gtmp)
    got = threading.Event()
    gw = mcp_gateway.Gateway("fake", [sys.executable, FAKE, log], mcp_gateway.CoreTara(c),
                             lambda line: got.set(), job_id="bench", session_id="bench")
    via = []
    for i in range(n):
        got.clear()
        t = time.perf_counter()
        gw.handle_client(msg(10_000 + i))
        got.wait(10)
        via.append((time.perf_counter() - t) * 1000)
    gw.close()
    c.audit._writer.close()
    d, g = stats(direct), stats(via)
    return {"direct": d, "through_gateway": g,
            "added_median_ms": round(g["median_ms"] - d["median_ms"], 3)}


def report(r):
    e = r["environment"]
    L = [f"# TARA performance measurements", "",
         f"Measured {e['date_utc']} on {e['platform']} ({e['machine']}), Python {e['python']}.",
         "In-process engine, temporary state, no AI risk agent, no network. "
         "Reproduce with `python tools/bench.py`.", "",
         "| Operation | Samples | Median | p95 | Max |", "|---|---|---|---|---|"]
    for key, label in (("authorize_allow", "authorize: allowed action"),
                       ("authorize_needs_approval", "authorize: action needing approval"),
                       ("consume_execution_bound", "consume: execution-bound grant"),
                       ("approve_round_trip_machine_time", "full approval round trip (machine time only)")):
        s = r[key]
        L.append(f"| {label} | {s['n']} | {s['median_ms']} ms | {s['p95_ms']} ms | {s['max_ms']} ms |")
    g = r["mcp_gateway"]
    for key, label in (("direct", "MCP tool call, direct to server"), ("through_gateway", "MCP tool call, through TARA gateway")):
        s = g[key]
        L.append(f"| {label} | {s['n']} | {s['median_ms']} ms | {s['p95_ms']} ms | {s['max_ms']} ms |")
    ca, av = r["concurrent_authorize"], r["audit_verify"]
    L += ["", f"- **Gateway overhead:** {g['added_median_ms']} ms added per MCP tool call (median).",
          f"- **Concurrent authorize:** {ca['requests']} requests from {ca['threads']} threads in {ca['seconds']} s "
          f"({ca['per_second']} per second; every limit check and record is serialized for correctness).",
          f"- **Audit verification:** {av['entries']} signed entries verified in {av['seconds']} s "
          f"({av['entries_per_second']} per second), result {'OK' if av['ok'] else 'FAILED'}.",
          "- The approval round trip excludes human time (reading and entering the code), which dominates in practice."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    r = main()
    if "--json" in sys.argv:
        with open(sys.argv[sys.argv.index("--json") + 1], "w", encoding="utf-8") as f:
            json.dump(r, f, indent=2)
    print(report(r))
