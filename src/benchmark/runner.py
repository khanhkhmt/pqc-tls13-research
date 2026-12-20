"""Điều phối thí nghiệm. Mỗi batch là một tiến trình mới (khoá mới, bộ nhớ mới) và thứ tự được xáo
trộn ngẫu nhiên, để xu hướng theo thời gian (nhiệt độ, xung nhịp) không dồn vào một thuật toán."""
import io
import json
import random
import subprocess
import time

import pandas as pd

from ..config import ALGS, BENCH_PRIMITIVES, LOGS, RAW, TLS_CONFIGS
from ..tls import client_server
from ..tls.certs import ensure_chain
from . import environment, python_layer, rejection

PROFILES = {
    # batch, mẫu/batch, mẫu chậm/batch (sinh khoá RSA), handshake/batch, handshake app/batch
    "full": dict(batches=5, n=2000, n_slow=40, hs=1000, app=200, py=400, rej=1000, rep=15),
    "pilot": dict(batches=2, n=200, n_slow=5, hs=100, app=50, py=50, rej=40, rep=5),
}


def _log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _prim(*args):
    r = subprocess.run([str(BENCH_PRIMITIVES), *map(str, args)], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"bench_primitives {args}: {r.stderr}")
    return r.stdout


def primitives(p, rng):
    _, cpu = environment.pick_cpus()
    frames, meta = [], []
    jobs = [("openssl", a) for a in ALGS] + [("liboqs", a) for a, v in ALGS.items() if v.liboqs]
    for b in range(p["batches"]):
        rng.shuffle(jobs)
        for backend, alg in jobs:
            snap = environment.snapshot()
            out = _prim("--backend", backend, "--alg", alg, "--n", p["n"], "--n-slow", p["n_slow"], "--warmup", 100, "--cpu", cpu)
            df = pd.read_csv(io.StringIO(out), names=["op", "index", "ns"])
            df.insert(0, "layer", backend)
            df.insert(1, "algorithm", alg)
            df.insert(3, "batch", b)
            frames.append(df)
            meta.append({"batch": b, "layer": backend, "algorithm": alg, **snap})
        _log(f"mật mã nguyên thuỷ: xong batch {b + 1}/{p['batches']}")
    pd.concat(frames).to_csv(RAW / "primitives.csv.gz", index=False)
    pd.DataFrame(meta).to_csv(RAW / "primitives_batches.csv", index=False)

    (RAW / "sizes.jsonl").write_text(_prim("--mode", "sizes"))
    (RAW / "memory.csv").write_text("algorithm,op,stack_peak_bytes,heap_peak_bytes\n" + _prim("--mode", "memory"))

    # Ba điều kiện ký để tách biến thiên do rejection sampling khỏi nhiễu hệ thống
    frames = []
    conditions = {"hedged_fixed_msg": (0, 0), "deterministic_fixed_msg": (1, 0), "deterministic_varying_msg": (1, 1)}
    for alg in rejection.EXPECTED_REPETITIONS:
        for cond, (det, vary) in conditions.items():
            for b in range(p["batches"]):
                out = _prim("--alg", alg, "--n", p["n"], "--warmup", 100, "--cpu", cpu, "--deterministic", det, "--vary-message", vary)
                df = pd.read_csv(io.StringIO(out), names=["op", "index", "ns"]).query("op == 'sign'").drop(columns="op")
                df.insert(0, "algorithm", alg)
                df.insert(1, "condition", cond)
                df.insert(2, "batch", b)
                frames.append(df)
    pd.concat(frames).to_csv(RAW / "signing_conditions.csv.gz", index=False)
    _log("rejection sampling: đo thời gian rồi đếm vòng lặp bằng bản tham chiếu")
    rejection.run(cpu, p["rej"], p["rep"])


def python(p):
    frames = [python_layer.run(n=p["py"], n_rsa_keygen=min(10, p["n_slow"]), batch=b) for b in range(p["batches"])]
    pd.concat(frames).to_csv(RAW / "python_layer.csv.gz", index=False)
    _log("tầng Python: xong")


def tls(p, rng):
    cpus = environment.pick_cpus()
    for cfg in TLS_CONFIGS:
        ensure_chain(cfg.auth)
    inspected = [{"id": c.id, "label": c.label, **client_server.inspect(c)} for c in TLS_CONFIGS]
    (RAW / "tls_inspect.json").write_text(json.dumps(inspected, indent=1) + "\n")
    for mode, n in (("full", p["hs"]), ("resume", max(p["hs"] // 2, 1)), ("app", p["app"])):
        frames, meta = [], []
        configs = list(TLS_CONFIGS)
        for b in range(p["batches"]):
            rng.shuffle(configs)
            for cfg in configs:
                snap = environment.snapshot()
                out, info, rc = client_server.run(cfg, mode, n=n, warmup=50, cpus=cpus)
                df = pd.read_csv(io.StringIO(out))
                df.insert(0, "config", cfg.id)
                df.insert(1, "batch", b)
                frames.append(df)
                info.pop("stderr")
                meta.append({"config": cfg.id, "batch": b, "exit_code": rc, **info, **snap})
            _log(f"TLS {mode}: xong batch {b + 1}/{p['batches']}")
        pd.concat(frames).to_csv(RAW / f"tls_{mode}.csv.gz", index=False)
        pd.DataFrame(meta).to_csv(RAW / f"tls_{mode}_batches.csv", index=False)


def run(what=("primitives", "python", "tls"), profile="full", seed=20261220):
    for d in (RAW, LOGS):
        d.mkdir(parents=True, exist_ok=True)
    p, rng, t0 = PROFILES[profile], random.Random(seed), time.time()
    start = environment.snapshot()
    env = environment.save({"profile": profile, "profile_parameters": p, "random_seed": seed, "state_before": start})
    _log(f"{env['cpu_model']} | {env['openssl']} | liboqs {env['liboqs']} | tải nền {start['loadavg_1m']}")
    if "primitives" in what:
        primitives(p, rng)
    if "python" in what:
        python(p)
    if "tls" in what:
        tls(p, rng)
    env |= {"state_after": environment.snapshot(), "duration_s": round(time.time() - t0)}
    (RAW.parent / "SYSTEM_ENVIRONMENT.json").write_text(json.dumps(env, ensure_ascii=False, indent=2) + "\n")
    _log(f"hoàn tất sau {env['duration_s']} giây")
