"""Từ results/raw tạo lại toàn bộ results/processed, results/charts và SUMMARY_TABLES.md."""
import json

import numpy as np
import pandas as pd
from scipy import stats as sps

from .. import config
from ..config import ALGS, CERT_TYPES, EXPECTED_REPETITIONS, KEX, SIG, TLS_BY_ID, TLS_CONFIGS
from . import charts
from .stats import paired_batch_difference, summarize

OP_VI = {"keygen": "sinh khoá", "encaps": "encaps", "decaps": "decaps", "derive": "derive", "encrypt": "mã hoá", "decrypt": "giải mã",
         "exchange": "cả lượt (khoá tạm)", "exchange_static": "cả lượt (khoá dùng lại)", "sign": "ký", "verify": "xác minh"}


def _num(x, d=1):
    if x is None or (isinstance(x, float) and np.isnan(x)):
        return "N/A"
    s = f"{x:,.{d}f}"
    return s.replace(",", " ").replace(".", ",").replace(" ", ".")


def _table(rows):
    df = pd.DataFrame(rows)
    return df.to_markdown(index=False, disable_numparse=True, colalign=["left"] + ["right"] * (len(df.columns) - 1))


def _rejection(cond, rej):
    fits, cv = [], []
    for alg, expected in EXPECTED_REPETITIONS.items():
        d = rej[rej.algorithm == alg]
        reg = sps.linregress(d.iterations, d.median_ns / 1000)
        k = d.iterations.to_numpy()
        # Kiểm định phù hợp với phân phối hình học có kỳ vọng do FIPS 204 công bố, gộp đuôi để mỗi ô >= 5
        p, edges = 1 / expected, 1
        while len(k) * p * (1 - p) ** edges >= 5:
            edges += 1
        obs = np.array([(k == i).sum() for i in range(1, edges)] + [(k >= edges).sum()])
        prob = np.array([p * (1 - p) ** (i - 1) for i in range(1, edges)] + [(1 - p) ** (edges - 1)])
        chi = sps.chisquare(obs, prob * len(k))
        fits.append({"algorithm": alg, "messages": len(d), "expected_iterations_fips204": expected, "mean_iterations": k.mean(),
                     "mean_iterations_se": k.std(ddof=1) / np.sqrt(len(k)), "max_iterations": k.max(), "setup_us": reg.intercept,
                     "per_iteration_us": reg.slope, "r2": reg.rvalue**2, "chi2_p_geometric": chi.pvalue})
        for c, g in cond[cond.algorithm == alg].groupby("condition", sort=False):
            x = g.groupby("batch").ns.agg(["mean", "std"])
            cv.append({"algorithm": alg, "condition": c, "n": len(g), "cv_within_batch_pct": (100 * x["std"] / x["mean"]).mean()})
    return pd.DataFrame(fits), pd.DataFrame(cv)


def _tls_table(full, batches, inspect):
    s = summarize(full, ["config"], "client_hs_ns").set_index("config")
    g = full.groupby("config", sort=False)
    s["tcp_connect_us"] = g.tcp_connect_ns.median() / 1000
    s["server_hs_us"] = g.server_hs_ns.median() / 1000
    s["client_cpu_us"], s["server_cpu_us"] = g.client_cpu_ns.median() / 1000, g.server_cpu_ns.median() / 1000
    s["cpu_utilization_pct"] = 100 * (g.client_cpu_ns.sum() + g.server_cpu_ns.sum()) / g.client_hs_ns.sum()
    s["sequential_hs_per_s"] = 1e9 / (g.tcp_connect_ns.mean() + g.client_hs_ns.mean())
    s["server_hs_per_cpu_s"] = 1e9 / g.server_cpu_ns.mean()
    s["attempted"], s["succeeded"] = g.ok.size(), g.ok.sum()
    s["success_pct"] = 100 * s.succeeded / s.attempted
    s["bytes_c2s"], s["bytes_s2c"] = g.bytes_c2s.median().astype(int), g.bytes_s2c.median().astype(int)
    s["bytes_s2c_min"], s["bytes_s2c_max"] = g.bytes_s2c.min(), g.bytes_s2c.max()
    s["bytes_total"] = s.bytes_c2s + s.bytes_s2c
    ins = pd.DataFrame(inspect).set_index("id")
    s["certificate_der_bytes"], s["client_heap_peak_bytes"] = ins.cert_der_bytes, ins.client_heap_peak_bytes
    b = batches.groupby("config")
    s["client_peak_rss_kb"], s["server_peak_rss_kb"] = b.client_peak_rss_kb.max(), b.server_peak_rss_kb.max()
    s.insert(0, "label", [TLS_BY_ID[i].label for i in s.index])
    s.insert(1, "family", [TLS_BY_ID[i].family for i in s.index])
    return s.loc[[c.id for c in TLS_CONFIGS]].reset_index()


def build():
    raw, out = config.RAW, config.PROCESSED
    for d in (out, config.CHARTS):
        d.mkdir(parents=True, exist_ok=True)

    prim_raw = pd.read_csv(raw / "primitives.csv.gz")
    prim = summarize(prim_raw, ["layer", "algorithm", "op"])
    sizes = pd.DataFrame(map(json.loads, (raw / "sizes.jsonl").read_text().splitlines())).set_index("algorithm")
    memory = pd.read_csv(raw / "memory.csv")
    py_raw = pd.read_csv(raw / "python_layer.csv.gz")
    roles = ["client_init", "server_respond", "client_finish"]
    ex = py_raw[py_raw.op.isin(roles)].groupby(["layer", "algorithm", "batch", "index"], sort=False).ns.sum().reset_index().assign(op="exchange")
    py = summarize(pd.concat([py_raw, ex]), ["layer", "algorithm", "op"])
    cond, rej = pd.read_csv(raw / "signing_conditions.csv.gz"), pd.read_csv(raw / "rejection_sampling.csv.gz")
    fits, cv = _rejection(cond, rej)
    hedged = summarize(cond[cond.condition == "hedged_fixed_msg"], ["algorithm"])
    inspect = json.loads((raw / "tls_inspect.json").read_text())
    full, resume, app = (pd.read_csv(raw / f"tls_{m}.csv.gz") for m in ("full", "resume", "app"))
    tls = _tls_table(full, pd.read_csv(raw / "tls_full_batches.csv"), inspect)
    res = summarize(resume, ["config"], "client_hs_ns").set_index("config")
    res["succeeded"], res["bytes_total"] = resume.groupby("config").ok.sum(), resume.groupby("config")[["bytes_c2s", "bytes_s2c"]].median().sum(axis=1)
    res = res.loc[[c.id for c in TLS_CONFIGS]].reset_index()
    apps = app.groupby("config").agg(n=("ok", "size"), succeeded=("ok", "sum"), first_rtt_1kib_us=("app_first_rtt_ns", "median"), rtt_1kib_us=("app_rtt_ns", "median"), bulk_1mib_us=("bulk_ns", "median"))
    apps[["first_rtt_1kib_us", "rtt_1kib_us", "bulk_1mib_us"]] /= 1000
    apps = apps.loc[[c.id for c in TLS_CONFIGS]].reset_index()

    effects = []
    for what, a, b in (("Thay X25519 bằng X25519MLKEM768, chứng chỉ ECDSA", "TLS-02", "TLS-05"), ("Thay X25519 bằng X25519MLKEM768, chứng chỉ RSA-3072", "TLS-01", "TLS-04"),
                       ("Thay X25519 bằng X25519MLKEM768, chứng chỉ ML-DSA-65", "TLS-08", "TLS-07"), ("Thay ECDSA bằng ML-DSA-65, khoá X25519", "TLS-02", "TLS-08"),
                       ("Thay ECDSA bằng ML-DSA-65, khoá X25519MLKEM768", "TLS-05", "TLS-07"), ("Thay RSA-3072 bằng ML-DSA-65, khoá X25519MLKEM768", "TLS-04", "TLS-07"),
                       ("Bỏ X25519, chỉ giữ ML-KEM-768, chứng chỉ ML-DSA-65", "TLS-07", "TLS-06"), ("Chuyển từ cổ điển (ECDSA) sang hậu lượng tử hoàn toàn", "TLS-02", "TLS-06")):
        d = paired_batch_difference(full, "config", a, b, "client_hs_ns")
        bt = tls.set_index("config").bytes_total
        effects.append({"change": what, "from": a, "to": b, **d, "extra_bytes": int(bt[b] - bt[a])})
    effects = pd.DataFrame(effects)

    for name, df in {"primitives_summary": prim, "python_layer_summary": py, "rejection_fit": fits, "signing_cv_by_condition": cv, "tls_full_summary": tls,
                     "tls_resumption_summary": res, "tls_application_summary": apps, "tls_effects": effects}.items():
        df.to_csv(out / f"{name}.csv", index=False, float_format="%.4f")
    sizes.reset_index().to_csv(out / "sizes.csv", index=False)

    charts.algorithm_charts(prim, sizes)
    charts.rejection_charts(cond, rej, fits)
    charts.tls_charts(tls, inspect, memory)
    charts.implementation_chart(prim, py)

    env = json.loads((config.RESULTS / "SYSTEM_ENVIRONMENT.json").read_text())
    P = prim.set_index(["layer", "algorithm", "op"])
    md = ["# Bảng tổng hợp kết quả", "",
          "File này được tạo tự động bằng `python scripts/run.py analyze` từ `results/raw/`. Không sửa tay.", "",
          f"Máy đo: {env['cpu_model']}, {env['os']}, {env['openssl']}, liboqs {env['liboqs']}. Thời điểm: {env['started'][:10]}. Commit mã nguồn: `{env['git_commit'][:7]}`.", "",
          "Thời gian tính bằng µs trừ khi ghi khác. Không loại bỏ outlier. P95/P99 là giá trị quan sát được (nearest-rank); cột lớn nhất là giá trị lớn nhất **đã thấy**, không phải worst-case."]

    def ops_table(names, layers):
        rows = []
        for layer in layers:
            for n in names:
                for op in [o for o in OP_VI if (layer, n, o) in P.index]:
                    r = P.loc[(layer, n, op)]
                    rows.append({"Thuật toán": n, "Thao tác": OP_VI[op], "n": _num(r.n, 0), "Trung vị": _num(r.median_us), "Trung bình": _num(r.mean_us), "Std": _num(r.std_us),
                                 "Nhỏ nhất": _num(r.min_us), "Lớn nhất": _num(r.max_us), "P95": _num(r.p95_us), "P99": _num(r.p99_us) if r.n >= 1000 else "N/A",
                                 "CV %": _num(r.cv_pct), "Lần/giây": _num(r.ops_per_s, 0)})
        return _table(rows)

    md += ["", "## 1. Thiết lập khoá, OpenSSL 3.5 (mọi thuật toán qua cùng một API)", "", ops_table([a.name for a in KEX], ["openssl"]),
           "", "P99 ghi N/A khi số mẫu dưới 1.000. `cả lượt` = client sinh khoá + server xử lý + client hoàn tất, có mã hoá/giải mã public key.",
           "", "## 2. Chữ ký số, OpenSSL 3.5", "", ops_table([a.name for a in SIG], ["openssl"]),
           "", "## 3. Đối chứng: ML-KEM và ML-DSA trong liboqs (mã AVX2)", "", ops_table([a for a, v in ALGS.items() if v.liboqs], ["liboqs"])]
    md += ["", "## 4. Kích thước (byte)", "", _table([
        {"Thuật toán": n, "Mức an toàn công bố": ALGS[n].strength, "Public key": _num(r.public_key, 0), "Private key": _num(r.private_key, 0),
         "Ciphertext / key share": _num(r.ciphertext_or_share, 0) if r.ciphertext_or_share else "–", "Bí mật chung": _num(r.shared_secret, 0) if r.shared_secret else "–",
         "Chữ ký": ("–" if not r.signature_max else _num(r.signature_max, 0) if r.signature_min == r.signature_max else f"{r.signature_min}–{r.signature_max}")}
        for n, r in sizes.loc[[a.name for a in KEX + SIG]].iterrows()]),
        "", "RSA ghi ở dạng DER. Mức an toàn là con số do NIST công bố, không phải kết quả đo. Các mức *không* tương đương nhau giữa hai cột họ thuật toán."]
    md += ["", "## 5. Bộ nhớ đỉnh của từng phép (KiB, OpenSSL 3.5, bộ nhớ native)", "", _table([
        {"Thuật toán": r.algorithm, "Thao tác": OP_VI[r.op], "Stack": _num(r.stack_peak_bytes / 1024), "Heap": _num(r.heap_peak_bytes / 1024)} for r in memory.itertuples()])]
    md += ["", "## 6. Rejection sampling của ML-DSA", "", _table([
        {"Tham số": r.algorithm, "Số thông điệp": _num(r.messages, 0), "Số vòng TB đếm được": f"{_num(r.mean_iterations, 2)} ± {_num(r.mean_iterations_se, 2)}", "FIPS 204": _num(r.expected_iterations_fips204, 2),
         "Nhiều nhất": r.max_iterations, "Phần cố định (µs)": _num(r.setup_us), "Mỗi vòng (µs)": _num(r.per_iteration_us), "R²": _num(r.r2, 4), "χ² hình học, p": _num(r.chi2_p_geometric, 3)} for r in fits.itertuples()]),
        "", "CV của thời gian ký theo điều kiện (tính trong từng batch rồi lấy trung bình):", ""]
    w = cv.pivot(index="algorithm", columns="condition", values="cv_within_batch_pct")
    md += [_table([{"Tham số": a, "Hedged, cùng thông điệp": _num(r.hedged_fixed_msg) + " %", "Deterministic, đổi thông điệp": _num(r.deterministic_varying_msg) + " %",
                    "Deterministic, cùng thông điệp (đối chứng)": _num(r.deterministic_fixed_msg) + " %"} for a, r in w.iterrows()]),
           "", "Phân phối thời gian ký hedged:", "", _table([{"Tham số": r.algorithm, "n": _num(r.n, 0), "Trung vị": _num(r.median_us), "Trung bình": _num(r.mean_us), "P95": _num(r.p95_us), "P99": _num(r.p99_us), "Lớn nhất đã thấy": _num(r.max_us), "CV %": _num(r.cv_pct)} for r in hedged.itertuples()])]
    md += ["", "## 7. TLS 1.3: full handshake", "", _table([
        {"ID": r.config, "Trao đổi khoá + xác thực": r.label, "Nhóm": charts.FAMILY_VI[r.family], "Thành công": f"{_num(r.succeeded, 0)}/{_num(r.attempted, 0)}", "Trung vị (ms)": _num(r.median_us / 1000, 3), "TB (ms)": _num(r.mean_us / 1000, 3),
         "Std (ms)": _num(r.std_us / 1000, 3), "P95 (ms)": _num(r.p95_us / 1000, 3), "P99 (ms)": _num(r.p99_us / 1000, 3), "CV %": _num(r.cv_pct), "Handshake/s tuần tự": _num(r.sequential_hs_per_s, 0)} for r in tls.itertuples()]),
        "", _table([
            {"ID": r.config, "Client→Server (B)": _num(r.bytes_c2s, 0), "Server→Client (B)": _num(r.bytes_s2c, 0), "Tổng (B)": _num(r.bytes_total, 0), "Chứng chỉ DER (B)": _num(r.certificate_der_bytes, 0),
             "CPU client (ms)": _num(r.client_cpu_us / 1000, 3), "CPU server (ms)": _num(r.server_cpu_us / 1000, 3), "Server: handshake/giây CPU": _num(r.server_hs_per_cpu_s, 0), "Mức dùng CPU %": _num(r.cpu_utilization_pct, 0),
             "Heap đỉnh client (KiB)": _num(r.client_heap_peak_bytes / 1024, 0), "RSS đỉnh server (MiB)": _num(r.server_peak_rss_kb / 1024)} for r in tls.itertuples()]),
        "", "Mức dùng CPU = (CPU client + CPU server) / thời gian handshake; 100 % ứng với một nhân bận liên tục."]
    md += ["", "### Tách ảnh hưởng của từng thay đổi", "", _table([
        {"Thay đổi": r.change, "Từ → đến": f"{r._2} → {r.to}", "Chênh trung vị (ms)": _num(r.diff_us / 1000, 3), "KTC 95 %": f"[{_num(r.ci95_low_us / 1000, 3)}; {_num(r.ci95_high_us / 1000, 3)}]", "Tỉ lệ": _num(r.ratio, 2) + "×", "Byte thêm": _num(r.extra_bytes, 0)} for r in effects.itertuples()]),
        "", f"Khoảng tin cậy ghép cặp theo batch ({int(effects.batches.iloc[0])} batch)."]
    md += ["", "## 8. TLS 1.3: session resumption (PSK + trao đổi khoá mới, đo riêng)", "", _table([
        {"ID": r.config, "Trao đổi khoá + xác thực gốc": TLS_BY_ID[r.config].label, "Thành công": f"{_num(r.succeeded, 0)}/{_num(r.n, 0)}", "Trung vị (ms)": _num(r.median_us / 1000, 3), "P95 (ms)": _num(r.p95_us / 1000, 3), "Tổng byte": _num(r.bytes_total, 0)} for r in res.itertuples()])]
    md += ["", "## 9. TLS 1.3: dữ liệu ứng dụng sau handshake", "", _table([
        {"ID": r.config, "n": _num(r.n, 0), "Echo 1 KiB đầu tiên (µs)": _num(r.first_rtt_1kib_us), "Echo 1 KiB khi ổn định (µs)": _num(r.rtt_1kib_us), "Tải 1 MiB, trung vị (µs)": _num(r.bulk_1mib_us, 0)} for r in apps.itertuples()])]
    md += ["", "## 10. Tầng Python (cryptography, liboqs-python)", "", _table([
        {"Thuật toán": n, "Cả lượt thiết lập khoá": _num(g.get("exchange")), "Sinh khoá": _num(g.get("keygen", g.get("client_init"))), "Ký": _num(g.get("sign")), "Xác minh": _num(g.get("verify"))}
        for n, g in ((a.name, py[py.algorithm == a.name].set_index("op").median_us) for a in KEX + SIG if a.name in set(py.algorithm))]),
        "", "Trung vị, µs. Gói `cryptography` tự đóng gói OpenSSL khác với bản dùng ở mục 1 và 2."]
    (config.RESULTS / "SUMMARY_TABLES.md").write_text("\n".join(md) + "\n")
    print(f"đã tạo {len(list(config.CHARTS.glob('*.png')))} biểu đồ và SUMMARY_TABLES.md trong {config.RESULTS.name}/")
