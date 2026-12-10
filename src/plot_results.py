"""
Module 3: Visualization & Report Table Generator

Reads CSV benchmark outputs from results/ and generates:
  1. High-resolution (300 DPI) publication-ready charts in results/charts/:
     - fig1_kem_sizes.png          : Public Key & Ciphertext sizes (ML-KEM vs ECC/RSA)
     - fig2_kem_speed.png          : KeyGen, Encaps, Decaps latency (log scale)
     - fig3_sig_sizes.png          : Public Key & Signature sizes (ML-DSA vs ECC/RSA)
     - fig4_sig_speed.png          : KeyGen, Sign, Verify latency (log scale)
     - fig5_sig_variance.png       : ML-DSA rejection-sampling signing latency distribution
     - fig6_tls13_handshake.png    : Real TLS 1.3 wire bytes & handshake latency
  2. results/SUMMARY_TABLES.md     : Clean Markdown tables ready to copy into the report.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
CHARTS_DIR = RESULTS_DIR / "charts"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 12,
    "axes.titleweight": "bold",
    "axes.grid": True,
    "grid.alpha": 0.3,
    "figure.dpi": 300,
})


def plot_kem_sizes(df: pd.DataFrame) -> None:
    sub = df[df["operation"] == "KeyGen"].copy()
    x = np.arange(len(sub))
    w = 0.36

    fig, ax = plt.subplots(figsize=(10, 5))
    b1 = ax.bar(x - w / 2, sub["public_key_bytes"], w, label="Public Key (bytes)", color="#2563EB")
    b2 = ax.bar(x + w / 2, sub["ciphertext_bytes"], w, label="Ciphertext / KeyShare (bytes)", color="#F59E0B")

    ax.set_xticks(x)
    ax.set_xticklabels(sub["algorithm"], rotation=20, ha="right")
    ax.set_ylabel("Kích thước (bytes)")
    ax.set_title("So sánh kích thước Public Key và Ciphertext: ML-KEM (liboqs) vs ECC/RSA")
    ax.legend()

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f"{int(h)}", xy=(bar.get_x() + bar.get_width() / 2, h),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8)

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "fig1_kem_sizes.png")
    plt.close()


def plot_kem_speed(df: pd.DataFrame) -> None:
    algs = df["algorithm"].unique()
    ops = ["KeyGen", "Encaps", "Decaps"]
    colors = {"KeyGen": "#10B981", "Encaps": "#2563EB", "Decaps": "#8B5CF6"}

    x = np.arange(len(algs))
    w = 0.25

    fig, ax = plt.subplots(figsize=(11, 5.2))
    for i, op in enumerate(ops):
        vals = [df[(df["algorithm"] == a) & (df["operation"] == op)]["mean_us"].values[0] for a in algs]
        bars = ax.bar(x + (i - 1) * w, vals, w, label=op, color=colors[op])
        for bar, v in zip(bars, vals):
            label = f"{v/1000:.1f}ms" if v >= 1000 else f"{v:.0f}µs"
            ax.annotate(label, xy=(bar.get_x() + bar.get_width() / 2, v),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=7, rotation=90)

    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels(algs, rotation=20, ha="right")
    ax.set_ylabel("Thời gian thực thi trung bình (µs, thang log)")
    ax.set_title("So sánh tốc độ Trao đổi khóa (KeyGen / Encaps / Decaps): ML-KEM vs ECC/RSA")
    ax.legend()
    ax.set_ylim(top=df["mean_us"].max() * 4.5)

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "fig2_kem_speed.png")
    plt.close()


def plot_sig_sizes(df: pd.DataFrame) -> None:
    sub = df[df["operation"] == "Sign"].copy()
    x = np.arange(len(sub))
    w = 0.36

    fig, ax = plt.subplots(figsize=(10, 5))
    b1 = ax.bar(x - w / 2, sub["public_key_bytes"], w, label="Public Key (bytes)", color="#0EA5E9")
    b2 = ax.bar(x + w / 2, sub["signature_bytes"], w, label="Signature (bytes)", color="#EF4444")

    ax.set_xticks(x)
    ax.set_xticklabels(sub["algorithm"], rotation=20, ha="right")
    ax.set_ylabel("Kích thước (bytes)")
    ax.set_title("So sánh kích thước Public Key và Chữ ký số: ML-DSA (liboqs) vs ECC/RSA")
    ax.legend()

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f"{int(h)}", xy=(bar.get_x() + bar.get_width() / 2, h),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8)

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "fig3_sig_sizes.png")
    plt.close()


def plot_sig_speed(df: pd.DataFrame) -> None:
    algs = df["algorithm"].unique()
    ops = ["KeyGen", "Sign", "Verify"]
    colors = {"KeyGen": "#10B981", "Sign": "#EF4444", "Verify": "#3B82F6"}

    x = np.arange(len(algs))
    w = 0.25

    fig, ax = plt.subplots(figsize=(11, 5.2))
    for i, op in enumerate(ops):
        vals = [df[(df["algorithm"] == a) & (df["operation"] == op)]["mean_us"].values[0] for a in algs]
        bars = ax.bar(x + (i - 1) * w, vals, w, label=op, color=colors[op])
        for bar, v in zip(bars, vals):
            label = f"{v/1000:.1f}ms" if v >= 1000 else f"{v:.0f}µs"
            ax.annotate(label, xy=(bar.get_x() + bar.get_width() / 2, v),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=7, rotation=90)

    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels(algs, rotation=20, ha="right")
    ax.set_ylabel("Thời gian thực thi trung bình (µs, thang log)")
    ax.set_title("So sánh tốc độ Chữ ký số (KeyGen / Sign / Verify): ML-DSA vs ECC/RSA")
    ax.legend()
    ax.set_ylim(top=df["mean_us"].max() * 4.5)

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "fig4_sig_speed.png")
    plt.close()


def plot_sig_variance(dist_df: pd.DataFrame) -> None:
    order = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Ed25519", "ECDSA-P256", "RSA-2048-PSS"]
    present = [a for a in order if a in dist_df["algorithm"].unique()]
    data = [dist_df[dist_df["algorithm"] == a]["sign_us"].values for a in present]

    fig, ax = plt.subplots(figsize=(10, 5))
    bp = ax.boxplot(data, tick_labels=present, patch_artist=True, showfliers=True,
                    flierprops=dict(marker="o", markersize=3, alpha=0.4))
    palette = ["#F97316", "#EA580C", "#C2410C", "#3B82F6", "#2563EB", "#6B7280"]
    for patch, color in zip(bp["boxes"], palette[: len(present)]):
        patch.set_facecolor(color)
        patch.set_alpha(0.75)

    ax.set_yscale("log")
    ax.set_ylabel("Thời gian ký mỗi lần (µs, thang log)")
    ax.set_title("Phân bố độ trễ thao tác Ký (thể hiện dao động Rejection Sampling của ML-DSA)")
    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "fig5_sig_variance.png")
    plt.close()


def plot_tls13(df: pd.DataFrame) -> None:
    x = np.arange(len(df))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2))

    # Left: Wire bytes stacked (C->S + S->C)
    ax1.bar(x, df["client_to_server_bytes"], label="Client -> Server (bytes)", color="#2563EB")
    ax1.bar(x, df["server_to_client_bytes"], bottom=df["client_to_server_bytes"],
            label="Server -> Client (bytes)", color="#F59E0B")
    for idx, total in enumerate(df["total_handshake_bytes"]):
        ax1.annotate(f"{int(total)} B", xy=(idx, total), xytext=(0, 3),
                     textcoords="offset points", ha="center", va="bottom", fontsize=8, fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(df["scenario"], rotation=25, ha="right", fontsize=8.5)
    ax1.set_ylabel("Tổng dung lượng truyền qua mạng (bytes)")
    ax1.set_title("Dung lượng gói tin bắt tay TLS 1.3")
    ax1.legend()

    # Right: Handshake latency
    cat_colors = {
        "Classical ECC": "#10B981",
        "Classical RSA": "#6B7280",
        "Hybrid PQC": "#2563EB",
        "Pure PQC": "#EF4444",
    }
    colors = [cat_colors.get(c, "#2563EB") for c in df["category"]]
    bars = ax2.bar(x, df["mean_ms"], yerr=df["std_ms"], capsize=3, color=colors)
    for bar, val in zip(bars, df["mean_ms"]):
        ax2.annotate(f"{val:.1f}ms", xy=(bar.get_x() + bar.get_width() / 2, val),
                     xytext=(0, 6), textcoords="offset points", ha="center", va="bottom", fontsize=8)
    ax2.set_xticks(x)
    ax2.set_xticklabels(df["scenario"], rotation=25, ha="right", fontsize=8.5)
    ax2.set_ylabel("Thời gian kết nối TLS 1.3 trung bình (ms)")
    ax2.set_title("Độ trễ bắt tay TLS 1.3 thực tế (OpenSSL 3.5)")

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "fig6_tls13_handshake.png")
    plt.close()


def write_markdown_summary(kem_df: pd.DataFrame, sig_df: pd.DataFrame, tls_df: pd.DataFrame) -> None:
    lines = ["# Bảng tổng hợp kết quả Benchmark (ML-KEM / ML-DSA vs RSA / ECC)\n"]

    lines.append("## 1. So sánh thuật toán Trao đổi khóa (KEM / KEX)\n")
    lines.append("| Thuật toán | Nhóm | Mức bảo mật | Public Key (B) | Secret Key (B) | Ciphertext (B) | KeyGen (µs) | Encaps (µs) | Decaps (µs) |")
    lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for alg in kem_df["algorithm"].unique():
        sub = kem_df[kem_df["algorithm"] == alg]
        r0 = sub.iloc[0]
        kg = sub[sub["operation"] == "KeyGen"]["mean_us"].values[0]
        en = sub[sub["operation"] == "Encaps"]["mean_us"].values[0]
        de = sub[sub["operation"] == "Decaps"]["mean_us"].values[0]
        lines.append(
            f"| {alg} | {r0['family']} | {r0['security_level']} | {int(r0['public_key_bytes'])} | "
            f"{int(r0['secret_key_bytes'])} | {int(r0['ciphertext_bytes'])} | {kg:.1f} | {en:.1f} | {de:.1f} |"
        )

    lines.append("\n## 2. So sánh thuật toán Chữ ký số (Digital Signatures)\n")
    lines.append("| Thuật toán | Nhóm | Mức bảo mật | Public Key (B) | Secret Key (B) | Signature (B) | KeyGen (µs) | Sign (µs) | Sign CV (%) | Verify (µs) |")
    lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for alg in sig_df["algorithm"].unique():
        sub = sig_df[sig_df["algorithm"] == alg]
        r0 = sub.iloc[0]
        kg = sub[sub["operation"] == "KeyGen"]["mean_us"].values[0]
        sg = sub[sub["operation"] == "Sign"]["mean_us"].values[0]
        cv = sub[sub["operation"] == "Sign"]["cv_pct"].values[0]
        vr = sub[sub["operation"] == "Verify"]["mean_us"].values[0]
        lines.append(
            f"| {alg} | {r0['family']} | {r0['security_level']} | {int(r0['public_key_bytes'])} | "
            f"{int(r0['secret_key_bytes'])} | {int(r0['signature_bytes'])} | {kg:.1f} | {sg:.1f} | {cv:.1f}% | {vr:.1f} |"
        )

    lines.append("\n## 3. Kết quả bắt tay TLS 1.3 thực tế (OpenSSL 3.5)\n")
    lines.append("| Kịch bản TLS 1.3 | Loại | Cert DER (B) | Client->Server (B) | Server->Client (B) | Tổng Wire (B) | Latency Mean (ms) | Latency Median (ms) |")
    lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for _, r in tls_df.iterrows():
        lines.append(
            f"| {r['scenario']} | {r['category']} | {int(r['server_cert_der_bytes'])} | "
            f"{int(r['client_to_server_bytes'])} | {int(r['server_to_client_bytes'])} | "
            f"{int(r['total_handshake_bytes'])} | {r['mean_ms']:.2f} | {r['median_ms']:.2f} |"
        )

    out_md = RESULTS_DIR / "SUMMARY_TABLES.md"
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Saved Markdown summary tables to: {out_md}")


def main() -> None:
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    kem_df = pd.read_csv(RESULTS_DIR / "kem_benchmark.csv")
    sig_df = pd.read_csv(RESULTS_DIR / "sig_benchmark.csv")
    dist_df = pd.read_csv(RESULTS_DIR / "sig_sign_distribution.csv")
    tls_df = pd.read_csv(RESULTS_DIR / "tls13_benchmark.csv")

    plot_kem_sizes(kem_df)
    plot_kem_speed(kem_df)
    plot_sig_sizes(sig_df)
    plot_sig_speed(sig_df)
    plot_sig_variance(dist_df)
    plot_tls13(tls_df)
    write_markdown_summary(kem_df, sig_df, tls_df)

    print(f"Generated 6 charts in: {CHARTS_DIR}")


if __name__ == "__main__":
    main()
