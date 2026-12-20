"""Vẽ biểu đồ 300 DPI từ các bảng trong results/processed và results/raw."""
import textwrap

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.lines import Line2D
from matplotlib.ticker import FuncFormatter, MaxNLocator

from .. import config
from ..config import ALGS, CLASSICAL, HYBRID, KEX, MIXED, PQC, SIG, TLS_BY_ID, TLS_CONFIGS

INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
COLOR = {CLASSICAL: "#257de0", HYBRID: "#f47230", PQC: "#00b894", MIXED: "#8a8a8a"}
FAMILY_VI = {CLASSICAL: "Cổ điển", HYBRID: "Khoá lai (hybrid)", PQC: "Hậu lượng tử", MIXED: "Đối chứng: khoá cổ điển, chữ ký ML-DSA"}
MARK = {"openssl": "o", "liboqs": "D"}

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.titlesize": 11, "axes.titleweight": "bold", "axes.titlelocation": "left",
    "axes.edgecolor": GRID, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": INK, "text.color": INK,
    "axes.spines.top": False, "axes.spines.right": False, "axes.spines.left": False, "axes.grid": True, "axes.axisbelow": True,
    "grid.color": GRID, "grid.linewidth": 0.8, "xtick.major.size": 0, "ytick.major.size": 0, "legend.frameon": False, "figure.facecolor": "white",
})


def _vi(s):
    """Dấu thập phân kiểu Việt Nam, để không lẫn với dấu chấm phân cách hàng nghìn."""
    return s.replace(".", ",")


def _time(us, _=None):
    return _vi(f"{us / 1e6:g} s" if us >= 1e6 else f"{us / 1000:.3g} ms" if us >= 1000 else f"{us:.3g} µs")


def _bytes(b, _=None):
    return f"{int(round(b)):,}".replace(",", ".")


def _save(fig, name, note=None):
    if note:
        fig.canvas.draw()
        box = fig.get_tightbbox()
        chars = int(box.width * 15.5)
        note = "\n".join(w for line in note.split("\n") for w in textwrap.wrap(line, chars))
        fig.text(box.x0 / fig.get_figwidth(), (box.y0 - 0.08) / fig.get_figheight(), note, fontsize=7.5, color=MUTED, va="top", ha="left")
    fig.savefig(config.CHARTS / name, dpi=300, bbox_inches="tight", pad_inches=0.15)
    plt.close(fig)


def _family_legend(ax, families, backends=False, **kw):
    h = [Line2D([], [], marker="o", ls="", ms=7, color=COLOR[f], label=FAMILY_VI[f]) for f in families]
    if backends:
        h += [Line2D([], [], marker=m, ls="", ms=6, color=MUTED, label=lbl) for m, lbl in (("o", "OpenSSL 3.5 (C thuần cho PQC)"), ("D", "liboqs (AVX2)"))]
    ax.legend(handles=h, fontsize=8, **kw)


def _dots(ax, prim, names, op, title, labels=None):
    """Trung vị (chấm) và khoảng min–P95 (vạch) trên thang log. Dùng chấm vì cột trên thang log không có gốc 0."""
    labels = labels or names
    for y, key in enumerate(names):
        name, operation = key if isinstance(key, tuple) else (key, op)
        c = COLOR[ALGS[name].family]
        rows = prim[(prim.algorithm == name) & (prim.op == operation)]
        for k, r in enumerate(rows.sort_values("layer", key=lambda s: s.map({"openssl": 0, "liboqs": 1})).itertuples()):
            yy = y + (0.17 if len(rows) == 2 and k else -0.17 if len(rows) == 2 else 0)
            ax.plot([r.min_us, r.p95_us], [yy, yy], color=c, lw=2, alpha=0.35, solid_capstyle="round")
            ax.plot(r.median_us, yy, MARK[r.layer], color=c, ms=8 if r.layer == "openssl" else 6.5, mec="white", mew=1.2)
            ax.annotate(_time(r.median_us), (r.p95_us, yy), xytext=(6, 0), textcoords="offset points", va="center", fontsize=7.5)
    ax.set_yticks(range(len(names)), labels)
    ax.set_ylim(len(names) - 0.4, -0.6)
    ax.set_xscale("log")
    ax.xaxis.set_major_formatter(FuncFormatter(_time))
    ax.grid(axis="y", visible=False)
    ax.margins(x=0.14)
    ax.set_title(title)


FAMS = [CLASSICAL, HYBRID, PQC]
NOTE = "Chấm: trung vị. Vạch mờ: từ nhỏ nhất đến P95. Thang log. Ghim một P-core, i7-1255U."


def algorithm_charts(prim, sizes):
    kex, sig = [a.name for a in KEX], [a.name for a in SIG]
    fig, (a, b) = plt.subplots(1, 2, figsize=(11.5, 4.6), gridspec_kw={"wspace": 0.35})
    _dots(a, prim, kex, "keygen", "Khoá thiết lập bí mật chung")
    _dots(b, prim, sig, "keygen", "Khoá chữ ký")
    _family_legend(a, FAMS, backends=True, loc="upper center", bbox_to_anchor=(1.1, -0.08), ncol=5)
    fig.suptitle("Thời gian sinh khoá", x=0.01, ha="left", fontweight="bold")
    _save(fig, "fig01_keygen_time.png", NOTE + " RSA phải tìm số nguyên tố ngẫu nhiên nên chậm và dao động mạnh.")

    names = [(n, "exchange") for n in kex] + [(n, "exchange_static") for n in kex if n.startswith("RSA")]
    labels = [f"{n} (khoá tạm)" if n.startswith("RSA") else n for n in kex] + [f"{n} (khoá dùng lại)" for n in kex if n.startswith("RSA")]
    fig, ax = plt.subplots(figsize=(8.5, 5))
    _dots(ax, prim, names, None, "Một lượt thiết lập khoá hoàn chỉnh, gồm việc của cả hai bên", labels)
    _family_legend(ax, FAMS, backends=True, loc="upper center", bbox_to_anchor=(0.4, -0.08), ncol=3)
    _save(fig, "fig02_key_establishment_time.png", NOTE + " OpenSSL tính cả mã hoá/giải mã public key; liboqs nhận sẵn dạng byte.")

    for op, f, t in (("sign", "fig03_signing_time.png", "Thời gian ký"), ("verify", "fig04_verification_time.png", "Thời gian xác minh chữ ký")):
        fig, ax = plt.subplots(figsize=(8.5, 4.4))
        _dots(ax, prim, sig, op, f"{t} (thông điệp CertificateVerify 130 byte)")
        _family_legend(ax, [CLASSICAL, PQC], backends=True, loc="upper center", bbox_to_anchor=(0.4, -0.08), ncol=4)
        _save(fig, f, NOTE)

    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.6), gridspec_kw={"wspace": 0.35})
    for ax, names, t in ((axes[0], kex, "Thiết lập khoá"), (axes[1], sig, "Chữ ký")):
        for y, n in enumerate(names):
            r, c = sizes.loc[n], COLOR[ALGS[n].family]
            ax.plot([r.public_key, r.private_key], [y, y], color=GRID, lw=1.5, zorder=1)
            ax.plot(r.public_key, y, "o", color=c, ms=8, mec="white", mew=1.2)
            ax.plot(r.private_key, y, "s", color=c, ms=7, mec="white", mew=1.2)
            lo, hi = sorted((int(r.public_key), int(r.private_key)))
            if lo != hi:
                ax.annotate(_bytes(lo), (lo, y), xytext=(-7, 0), textcoords="offset points", va="center", ha="right", fontsize=7.5)
            ax.annotate(_bytes(hi) + ("  (cả hai khoá)" if lo == hi else ""), (hi, y), xytext=(7, 0), textcoords="offset points", va="center", fontsize=7.5)
        ax.set_yticks(range(len(names)), names)
        ax.set_ylim(len(names) - 0.4, -0.6)
        ax.set_xscale("log")
        ax.xaxis.set_major_formatter(FuncFormatter(_bytes))
        ax.set_xlabel("byte (thang log)")
        ax.grid(axis="y", visible=False)
        ax.margins(x=0.16)
        ax.set_title(t)
    h = [Line2D([], [], marker=m, ls="", ms=7, color=MUTED, label=t) for m, t in (("o", "Public key"), ("s", "Private key"))]
    h += [Line2D([], [], marker="o", ls="", ms=7, color=COLOR[f], label=FAMILY_VI[f]) for f in FAMS]
    axes[0].legend(handles=h, loc="upper center", bbox_to_anchor=(1.1, -0.14), ncol=5, fontsize=8)
    fig.suptitle("Kích thước public key và private key", x=0.01, ha="left", fontweight="bold")
    _save(fig, "fig05_key_sizes.png", "RSA: dạng DER (SubjectPublicKeyInfo / PKCS#8). Các thuật toán khác: dạng thô theo chuẩn; private key ML-KEM/ML-DSA là dạng khai triển của FIPS 203/204.")

    fig, ax = plt.subplots(figsize=(8, 3.6))
    vals = [sizes.loc[n].signature_max for n in sig]
    ax.barh(range(len(sig)), vals, height=0.55, color=[COLOR[ALGS[n].family] for n in sig])
    for y, v in enumerate(vals):
        ax.annotate(_bytes(v), (v, y), xytext=(5, 0), textcoords="offset points", va="center", fontsize=8)
    ax.set_yticks(range(len(sig)), sig)
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)
    ax.xaxis.set_major_formatter(FuncFormatter(_bytes))
    ax.set_xlabel("byte")
    ax.set_title("Kích thước chữ ký")
    _family_legend(ax, [CLASSICAL, PQC], loc="lower right", bbox_to_anchor=(1, 0.55))
    _save(fig, "fig06_signature_sizes.png", "ECDSA mã hoá DER nên dài ngắn khác nhau vài byte giữa các lần ký; biểu đồ ghi giá trị lớn nhất trong 400 chữ ký.")


def rejection_charts(cond, rej, fits):
    algs = list(fits.algorithm)
    fig, axes = plt.subplots(1, 3, figsize=(11.5, 3.4), gridspec_kw={"wspace": 0.25})
    for ax, alg in zip(axes, algs):
        x = cond[(cond.algorithm == alg) & (cond.condition == "hedged_fixed_msg")].ns / 1000
        p99 = np.percentile(x, 99, method="inverted_cdf")
        shown = np.percentile(x, 99.5)
        ax.hist(x[x <= shown], bins=140, color=COLOR[PQC])
        for v, t in ((np.median(x), "trung vị"), (p99, "P99")):
            ax.axvline(v, color=MUTED, lw=1.5, ls=(0, (6, 4)))
            ax.annotate(f" {t}\n {_time(v)}", (v, ax.get_ylim()[1] * 0.97), fontsize=7.5, va="top")
        ax.set_title(f"{alg} (n = {_bytes(len(x))})")
        ax.xaxis.set_major_formatter(FuncFormatter(_time))
        ax.xaxis.set_major_locator(MaxNLocator(5))
        ax.set_xlabel("thời gian ký")
        ax.grid(axis="x", visible=False)
    axes[0].set_ylabel("số chữ ký")
    fig.suptitle("Phân phối thời gian ký ML-DSA: các cụm cách đều nhau ứng với số vòng rejection sampling", x=0.01, y=1.04, ha="left", fontweight="bold")
    _save(fig, "fig07_mldsa_signing_distribution.png", "OpenSSL 3.5, chế độ hedged (mặc định). Trục cắt ở P99,5 để thấy rõ các cụm; bảng số liệu vẫn tính trên toàn bộ mẫu.")

    fig, axes = plt.subplots(1, 3, figsize=(11.5, 3.6), gridspec_kw={"wspace": 0.25})
    rng = np.random.default_rng(0)
    for ax, f in zip(axes, fits.itertuples()):
        d = rej[rej.algorithm == f.algorithm]
        ax.plot(d.iterations + rng.uniform(-0.18, 0.18, len(d)), d.median_ns / 1000, "o", ms=3, color=COLOR[PQC], alpha=0.35, mec="none")
        k = np.array([1, d.iterations.max()])
        ax.plot(k, f.setup_us + f.per_iteration_us * k, color=INK, lw=1.5)
        ax.set_title(f.algorithm)
        ax.annotate(_vi(f"{f.setup_us:.0f} + {f.per_iteration_us:.1f}·k (µs)\nR² = {f.r2:.4f}"), (0.05, 0.95), xycoords="axes fraction", va="top", fontsize=8.5)
        ax.set_xlabel("số vòng lặp k")
        ax.yaxis.set_major_formatter(FuncFormatter(_time))
    axes[0].set_ylabel("thời gian ký (trung vị)")
    fig.suptitle("Thời gian ký gần như do số vòng lặp quyết định", x=0.01, y=1.03, ha="left", fontweight="bold")
    _save(fig, "fig13_rejection_iterations.png", "Mỗi chấm là một thông điệp, ký deterministic bằng OpenSSL. k được đếm ở bản cài đặt FIPS 204 độc lập cho ra chữ ký trùng từng byte, không suy từ thời gian.")


def _tls_axis(ax, ids):
    ax.set_yticks(range(len(ids)), [f"{i}  {TLS_BY_ID[i].label}" for i in ids])
    ax.set_ylim(len(ids) - 0.4, -0.6)
    ax.grid(axis="y", visible=False)


def tls_charts(tls, inspect, memory):
    ids = [c.id for c in TLS_CONFIGS]
    t = tls.set_index("config")
    fig, ax = plt.subplots(figsize=(8.5, 5))
    for y, i in enumerate(ids):
        r, c = t.loc[i], COLOR[TLS_BY_ID[i].family]
        ax.barh(y, r.median_us, height=0.5, color=c)
        ax.plot([r.median_us, r.p95_us], [y, y], color=INK, lw=1)
        ax.annotate(_vi(f"{r.median_us / 1000:.2f}  (P95 {r.p95_us / 1000:.2f})"), (r.p95_us, y), xytext=(5, 0), textcoords="offset points", va="center", fontsize=8)
    _tls_axis(ax, ids)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: _vi(f"{v / 1000:g} ms")))
    ax.set_title("Độ trễ full handshake TLS 1.3 (localhost)")
    ax.margins(x=0.16)
    _family_legend(ax, [*FAMS, MIXED], loc="upper center", bbox_to_anchor=(0.3, -0.07), ncol=2)
    _save(fig, "fig08_tls_handshake_latency.png", "Cột và số đầu: trung vị (ms). Vạch: đến P95. Đo phía client từ lúc gọi SSL_connect đến khi xong; OpenSSL 3.5, TLS_AES_256_GCM_SHA384.")

    parts = [("Trao đổi khoá (ClientHello + ServerHello)", (1, 2), "#6a4ce2"), ("Certificate", (11,), "#ee7fac"), ("CertificateVerify (chữ ký)", (15,), "#f2a600"), ("Còn lại (Finished, khung bản ghi...)", None, "#b5b5b5")]
    fig, ax = plt.subplots(figsize=(8.5, 5))
    for y, r in enumerate(inspect):
        total, left = r["bytes_c2s"] + r["bytes_s2c"], 0
        sums = [sum(m["bytes"] for m in r["messages"] if m["type"] in p[1]) if p[1] else 0 for p in parts]
        sums[-1] = total - sum(sums)
        for v, p in zip(sums, parts):
            ax.barh(y, v, left=left, height=0.5, color=p[2], edgecolor="white", lw=1.2, label=p[0] if y == 0 else None)
            left += v
        ax.annotate(_bytes(total), (total, y), xytext=(5, 0), textcoords="offset points", va="center", fontsize=8)
    _tls_axis(ax, ids)
    ax.xaxis.set_major_formatter(FuncFormatter(_bytes))
    ax.set_xlabel("byte, cả hai chiều")
    ax.set_title("Dung lượng truyền trong một full handshake")
    ax.legend(loc="upper center", bbox_to_anchor=(0.3, -0.12), ncol=2, fontsize=8)
    _save(fig, "fig09_tls_handshake_bytes.png", "Đếm tại BIO của client, gồm header bản ghi TLS, chưa gồm header TCP/IP. Server chỉ gửi chứng chỉ của chính nó (không có CA trung gian).")

    fig, (a, b) = plt.subplots(1, 2, figsize=(13, 5), gridspec_kw={"wspace": 0.5})
    for k, (col, lbl, c) in enumerate((("client_cpu_us", "Client", "#6a4ce2"), ("server_cpu_us", "Server", "#f2a600"))):
        v = t.loc[ids, col] / 1000
        a.barh(np.arange(len(ids)) + (k - 0.5) * 0.36, v, height=0.32, color=c, label=lbl)
        for y, x in enumerate(v):
            a.annotate(_vi(f"{x:.2f}"), (x, y + (k - 0.5) * 0.36), xytext=(4, 0), textcoords="offset points", va="center", fontsize=7)
    _tls_axis(a, ids)
    a.xaxis.set_major_formatter(FuncFormatter(lambda v, _: _vi(f"{v:g}")))
    a.set_xlabel("ms CPU mỗi handshake (trung vị)")
    a.set_title("Thời gian CPU")
    a.legend(loc="lower right", fontsize=8)
    names = [x.name for x in KEX + SIG]
    m = memory.assign(total=memory.stack_peak_bytes + memory.heap_peak_bytes).groupby("algorithm").total.max() / 1024
    b.barh(range(len(names)), m.loc[names], height=0.55, color=[COLOR[ALGS[n].family] for n in names])
    for y, n in enumerate(names):
        b.annotate(f"{m[n]:.0f}", (m[n], y), xytext=(4, 0), textcoords="offset points", va="center", fontsize=7.5)
    b.set_yticks(range(len(names)), names)
    b.invert_yaxis()
    b.grid(axis="y", visible=False)
    b.set_xlabel("KiB (stack + heap, thao tác tốn nhất)")
    b.set_title("Bộ nhớ đỉnh của một phép mật mã")
    _family_legend(b, FAMS, loc="upper right")
    _save(fig, "fig10_cpu_memory.png", "Bộ nhớ native của OpenSSL 3.5: stack đo bằng cách tô mẫu vùng nhớ, heap đo qua CRYPTO_set_mem_functions. Không phải bộ nhớ của tiến trình Python hay toàn hệ thống.")

    chosen = ["TLS-02", "TLS-05", "TLS-07", "TLS-06"]
    fig, axes = plt.subplots(1, 3, figsize=(12, 2.9), gridspec_kw={"wspace": 0.12}, sharey=True)
    for ax, col, title in zip(axes, ("median_us", "server_cpu_us", "bytes_total"), ("Độ trễ handshake", "CPU phía server", "Dung lượng truyền")):
        v = t.loc[chosen, col] / t.loc["TLS-02", col]
        ax.barh(range(4), v, height=0.5, color=[COLOR[TLS_BY_ID[i].family] for i in chosen])
        for y, x in enumerate(v):
            ax.annotate(_vi(f"{x:.2f}×"), (x, y), xytext=(5, 0), textcoords="offset points", va="center", fontsize=8.5)
        ax.axvline(1, color=MUTED, lw=1.5, ls=(0, (6, 4)))
        _tls_axis(ax, chosen)
        ax.margins(x=0.15)
        ax.set_title(title)
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: _vi(f"{v:g}×")))
    _family_legend(axes[1], FAMS, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3)
    fig.suptitle("Cổ điển, lai và hậu lượng tử so với TLS-02 (= 1×)", x=0.01, y=1.08, ha="left", fontweight="bold")
    _save(fig, "fig11_classical_hybrid_pqc.png")

    fig, ax = plt.subplots(figsize=(8.5, 5))
    for i in ids:
        r = t.loc[i]
        ax.plot(r.bytes_total, r.median_us / 1000, "o", ms=9, color=COLOR[TLS_BY_ID[i].family], mec="white", mew=1.5)
        below = i in ("TLS-02", "TLS-06")
        ax.annotate(i, (r.bytes_total, r.median_us / 1000), xytext=(-7 if i == "TLS-08" else 7, -11 if below else 4), textcoords="offset points",
                    ha="right" if i == "TLS-08" else "left", fontsize=8)
    ax.set_xscale("log")
    ax.set_xticks([1000, 2000, 5000, 10000, 20000])
    ax.minorticks_off()
    ax.xaxis.set_major_formatter(FuncFormatter(_bytes))
    ax.set_ylim(0)
    ax.set_xlabel("byte truyền trong handshake (thang log)")
    ax.set_ylabel("trung vị độ trễ (ms)")
    ax.set_title("Đánh đổi giữa độ trễ và dung lượng: càng gần góc trái dưới càng tốt")
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: _vi(f"{v:.2f}")))
    _family_legend(ax, [*FAMS, MIXED], loc="upper center", bbox_to_anchor=(0.45, -0.12), ncol=2)
    _save(fig, "fig12_latency_vs_bytes.png", "\n".join(" · ".join(f"{i}: {TLS_BY_ID[i].label}" for i in ids[k:k + 3]) for k in range(0, 12, 3)))


def implementation_chart(prim, py):
    rows = [("ML-KEM-768", "exchange"), ("ML-DSA-65", "sign"), ("ML-DSA-65", "verify"), ("X25519", "exchange"), ("ECDSA-P256", "sign"), ("ECDSA-P256", "verify"), ("RSA-3072-PSS", "sign")]
    vi = {"exchange": "một lượt thiết lập khoá", "sign": "ký", "verify": "xác minh"}
    shape = {"openssl": ("o", "C, OpenSSL 3.5"), "liboqs": ("D", "C, liboqs (AVX2)"), "python": ("^", "Python (liboqs-python / cryptography)")}
    allr = __import__("pandas").concat([prim, py])
    fig, ax = plt.subplots(figsize=(8.5, 4))
    for y, (n, op) in enumerate(rows):
        for layer, (m, _) in shape.items():
            r = allr[(allr.algorithm == n) & (allr.op == op) & (allr.layer == layer)]
            if len(r):
                ax.plot(r.median_us.iloc[0], y, m, ms=8, color=COLOR[ALGS[n].family], mec="white", mew=1.2)
    ax.set_yticks(range(len(rows)), [f"{n}: {vi[o]}" for n, o in rows])
    ax.set_ylim(len(rows) - 0.4, -0.6)
    ax.set_xscale("log")
    ax.xaxis.set_major_formatter(FuncFormatter(_time))
    ax.grid(axis="y", visible=False)
    ax.set_title("Cùng một thuật toán, kết quả phụ thuộc bản cài đặt")
    ax.legend(handles=[Line2D([], [], marker=m, ls="", ms=7, color=MUTED, label=t) for m, t in shape.values()], loc="upper center", bbox_to_anchor=(0.35, -0.1), ncol=3, fontsize=8)
    _save(fig, "fig14_implementation_effect.png", "Trung vị, thang log. Gói cryptography đi kèm OpenSSL 4.1.1 riêng, khác bản 3.5.10 dùng cho chương trình C.")
