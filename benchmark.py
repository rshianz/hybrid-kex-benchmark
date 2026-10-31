"""
Experiment 1: algo run time + key_exchange message size 

    python benchmark.py [--n 1000] [--rounds 5] [--out results]

for each sheme and each round we run N full exchange, every phase
(client keygen / server resp / client finish) is timed separately with
time.perf_counter_ns(). rounds are interleaved (abcabcabc ... ) so slow drift 
of the machine hits all shemes alike. a correctness check is done on every single 
exchange 

"""


import argparse, csv, gc, json, os, platform, statistics as st, time 
import oqs 
import cryptography
from kex_schemes import X25519, MLKEM, Hybrid, main_schemes, derive_key 

PHASES = ("client_keygen" , "server_respond", "client_finish" )

def one_round(scheme, n , warmup=200): 
    for _ in range(warmup): 
        s, cm = scheme.client_keygen() 
        sm, k1 = scheme.server_respond(cm) 
        assert scheme.client_finish(s, sm) == k1 
    t = {p: [] for p in PHASES}
    sizes =None 
    gc.disable() 
    for _ in range(n): 
        a = time.perf_counter_ns() 
        state, cm = scheme.client_keygen() 
        b = time.perf_counter_ns() 
        sm, k_srv = scheme.server_respond(cm) 
        c = time.perf_counter_ns() 
        k_cli = scheme.client_finish(state, sm) 
        d = time.perf_counter_ns()
        assert k_cli == k_srv, "shared secrets differ!" 
        t["client_keygen"].append((b - a) / 1e3)    # microseconds
        t["server_respond"].append((c - b) / 1e3)
        t["client_finish"].append((d - c) / 1e3)
        sizes = (len(cm), len(sm), len(k_cli))
    gc.enable() 
    return t, sizes

def kdf_cost(n=2000): 
    ss, cm, sm = os.urandom(64), os.urandom(1216) , os.urandom(1120) 
    ts = [] 
    for _ in range(n): 
        a = time.perf_counter_ns(); derive_key(ss, cm, sm) 
        ts.append((time.perf_counter_ns() - a) / 1e3) 
    return st.median(ts)

def pct(xs, p): 
    xs = sorted(xs); return xs[min(len(xs) - 1, int(p / 100 * len(xs)))] 

def summarize(samples): 
    return dict(mean=st.mean(samples), median=st.median(samples),
        p95=pct(samples, 95), std=st.pstdev(samples))

def run(schemes, n , rounds): 
    pooled = {s.label: {p: [] for p in PHASES} for s in schemes}
    per_round_total_median = {s.label: [] for s in schemes} 
    sizes = {} 

    for r in range(rounds): 
        for s in schemes: 
            t, sz = one_round(s, n ) 
            sizes[s.label] = sz
            tot = [a + b + c for a, b, c in zip(*(t[p] for p in PHASES))]
            per_round_total_median[s.label].append(st.median(tot)) 
            for p in PHASES: 
                pooled[s.label][p] += t[p] 
        print(f"    round {r + 1}/{rounds} DONE" )
    rows = [] 
    for s in schemes: 
        d = pooled[s.label] 
        tot = [a + b + c for a, b, c in zip(*(d[p] for p in PHASES))] 
        cm , sm , ss = sizes[s.label] 

        rows.append(dict(
            scheme=s.label, type=s.name, n_samples=len(tot),
            client_keygen_us=summarize(d["client_keygen"]),
            server_respond_us=summarize(d["server_respond"]),
            client_finish_us=summarize(d["client_finish"]),
            total_cpu_us=summarize(tot),
            total_median_per_round=per_round_total_median[s.label],
            client_msg_bytes=cm, server_msg_bytes=sm,
            total_msg_bytes=cm + sm, raw_secret_bytes=ss))
    return rows 

 

def env_info():  ## should i change? 
    cpu = "?" 
    try: 
        for line in open("/proc/cpuinfo"): 
            if line.startswith("model name"): 
                cpu = line.split(":", 1)[1].strip(); break 
    except OSError: 
        pass 
    return dict(cpu=cpu, cores=os.cpu_count(), os=platform.platform(),
        python=platform.python_version(), cryptography=cryptography.__version__, 
        liboqs=oqs.oqs_version(), liboqs_python=oqs.oqs_python_version()) 

def write_outputs(rows, out, tag):
    os.makedirs(out, exist_ok=True)
    with open(f"{out}/{tag}.json", "w") as f:
        json.dump(dict(env=env_info(), rows=rows), f, indent=1)
    with open(f"{out}/{tag}.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scheme", "client_keygen_us", "server_respond_us",
                    "client_finish_us", "total_mean_us", "total_median_us",
                    "total_p95_us", "total_std_us", "client_msg_B",
                    "server_msg_B", "total_msg_B"])
        for r in rows:
            w.writerow([r["scheme"], f'{r["client_keygen_us"]["median"]:.1f}',
                        f'{r["server_respond_us"]["median"]:.1f}',
                        f'{r["client_finish_us"]["median"]:.1f}',
                        f'{r["total_cpu_us"]["mean"]:.1f}',
                        f'{r["total_cpu_us"]["median"]:.1f}',
                        f'{r["total_cpu_us"]["p95"]:.1f}',
                        f'{r["total_cpu_us"]["std"]:.1f}',
                        r["client_msg_bytes"], r["server_msg_bytes"],
                        r["total_msg_bytes"]])


    

if __name__ == "__main__": 
    ap = argparse.ArgumentParser() 
    ap.add_argument("--n", type=int, default=1000) 
    ap.add_argument("--rounds", type=int, default=5) 
    ap.add_argument("--out", default="results") 
    a = ap.parse_args() 
    print("env:" , env_info()) 
    print("= main expriment: ml-kem parameter sets = ") 
    rows = run(main_schemes(), a.n, a.rounds) 
    write_outputs(rows, a.out, "main")
    print("= supplementary: ML-KEM parameter sets =") 
    sup = [X25519(), MLKEM("ML-KEM-512"), MLKEM("ML-KEM-768"), MLKEM("ML-KEM-1024"), 
           Hybrid("ML-KEM-512"), Hybrid("ML-KEM-768"), Hybrid("ML-KEM-1024")]
    
    write_outputs(run(sup, max(a.n // 2, 200), max(a.rounds - 2, 3)), a.out, "supplementary")
    print("HKDF-SHA256 median cost: ", round(kdf_cost() , 1))
    
    for r in rows: 
        print(f'{r["scheme"]:22s} total median {r["total_cpu_us"]["median"]:8.1f} us     '     
              f'msgs {r["client_msg_bytes"]}+{r["server_msg_bytes"]}={r"total_msg_bytes"} B') 