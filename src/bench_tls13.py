"""
Module 2: Real TLS 1.3 Handshake Demo & Benchmark (Windows Native via OpenSSL 3.5+)

Generates real X.509 CA + Server certificates for Classical (RSA, ECDSA) and
Post-Quantum (ML-DSA-44/65/87) algorithms, runs live TLS 1.3 Client-Server
handshakes on localhost, and measures:
  1. Exact X.509 Certificate size (DER bytes)
  2. Exact TLS 1.3 wire bytes (Client->Server, Server->Client, Total bytes) via a local TCP byte-counting proxy
  3. Handshake latency (ms) and throughput (handshakes/sec)

Output:
  - results/tls13_benchmark.csv
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CERTS_DIR = PROJECT_ROOT / "certs"
RESULTS_DIR = PROJECT_ROOT / "results"


def find_openssl() -> str:
    """Locate an OpenSSL 3.5+ executable on Windows."""
    candidates = [
        shutil.which("openssl"),
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        r"C:\msys64\ucrt64\bin\openssl.exe",
    ]
    for cand in candidates:
        if cand and Path(cand).is_file():
            return str(cand)
    raise FileNotFoundError(
        "Không tìm thấy lệnh 'openssl' trên hệ thống.\n"
        "Hãy cài OpenSSL 3.5+ trên Windows theo hướng dẫn trong README.md."
    )


def verify_openssl_pqc(openssl_bin: str) -> str:
    """Ensure OpenSSL supports native ML-KEM and ML-DSA (OpenSSL >= 3.5)."""
    ver = subprocess.check_output([openssl_bin, "version"], text=True).strip()
    kems = subprocess.check_output([openssl_bin, "list", "-kem-algorithms"], text=True)
    if "ML-KEM-768" not in kems:
        raise RuntimeError(
            f"Phiên bản OpenSSL hiện tại ({ver}) chưa hỗ trợ sẵn ML-KEM / ML-DSA.\n"
            "Cần OpenSSL >= 3.5.0. Xem mục cài đặt OpenSSL 3.5+ trong README.md."
        )
    return ver


def run_cmd(cmd: List[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
    return res.stdout


def ensure_minimal_openssl_cnf() -> Path:
    """Create a minimal X.509v3 openssl.cnf so `openssl req`/`x509` works on Windows without OPENSSL_CONF."""
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    cnf_path = CERTS_DIR / "openssl_min.cnf"
    cnf_path.write_text(
        "[req]\n"
        "distinguished_name = req_distinguished_name\n"
        "prompt = no\n\n"
        "[req_distinguished_name]\n"
        "CN = localhost\n\n"
        "[v3_ca]\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid:always,issuer\n"
        "basicConstraints = critical, CA:TRUE\n"
        "keyUsage = critical, digitalSignature, cRLSign, keyCertSign\n\n"
        "[v3_server]\n"
        "basicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectAltName = DNS:localhost, IP:127.0.0.1\n",
        encoding="utf-8",
    )
    return cnf_path


def generate_cert_chain(openssl_bin: str, sig_label: str) -> Tuple[Path, Path, Path, int]:
    """Generate a CA cert and a server cert signed with the specified signature algorithm."""
    cnf_path = ensure_minimal_openssl_cnf()
    prefix = CERTS_DIR / sig_label.lower().replace("-", "_")
    ca_key = Path(f"{prefix}_ca.key")
    ca_crt = Path(f"{prefix}_ca.crt")
    srv_key = Path(f"{prefix}_srv.key")
    srv_csr = Path(f"{prefix}_srv.csr")
    srv_crt = Path(f"{prefix}_srv.crt")
    srv_der = Path(f"{prefix}_srv.der")

    if sig_label == "ECDSA-P256":
        gen_args = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]
    elif sig_label == "RSA-2048":
        gen_args = ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]
    elif sig_label == "RSA-3072":
        gen_args = ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"]
    elif sig_label in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        gen_args = ["-algorithm", sig_label]
    else:
        raise ValueError(f"Unsupported signature scheme: {sig_label}")

    if not (ca_crt.exists() and srv_crt.exists() and srv_key.exists() and srv_der.exists()):
        # 1. CA key & self-signed X.509v3 CA cert
        run_cmd([openssl_bin, "genpkey", *gen_args, "-out", str(ca_key)])
        run_cmd([
            openssl_bin, "req", "-x509", "-new", "-config", str(cnf_path),
            "-extensions", "v3_ca",
            "-key", str(ca_key), "-out", str(ca_crt), "-days", "365",
            "-subj", f"/CN=PQC-Research-CA-{sig_label}",
        ])
        # 2. Server key, CSR & X.509v3 server cert
        run_cmd([openssl_bin, "genpkey", *gen_args, "-out", str(srv_key)])
        run_cmd([
            openssl_bin, "req", "-new", "-config", str(cnf_path),
            "-key", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=localhost",
        ])
        run_cmd([
            openssl_bin, "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-extfile", str(cnf_path), "-extensions", "v3_server",
            "-out", str(srv_crt), "-days", "365",
        ])
        run_cmd([
            openssl_bin, "x509", "-in", str(srv_crt), "-outform", "DER", "-out", str(srv_der)
        ])

    cert_der_bytes = srv_der.stat().st_size
    return ca_crt, srv_crt, srv_key, cert_der_bytes


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class CountingTCPProxy:
    """Single-connection TCP proxy that counts exact bytes in both directions."""

    def __init__(self, target_host: str, target_port: int) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listen_sock.bind(("127.0.0.1", 0))
        self.listen_port = int(self.listen_sock.getsockname()[1])
        self.listen_sock.listen(1)
        self.listen_sock.settimeout(10.0)
        self.c2s_bytes = 0
        self.s2c_bytes = 0
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _pipe(self, src: socket.socket, dst: socket.socket, direction: str) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if direction == "c2s":
                    self.c2s_bytes += len(data)
                else:
                    self.s2c_bytes += len(data)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _run(self) -> None:
        client_sock: Optional[socket.socket] = None
        server_sock: Optional[socket.socket] = None
        try:
            client_sock, _ = self.listen_sock.accept()
            server_sock = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
            t1 = threading.Thread(target=self._pipe, args=(client_sock, server_sock, "c2s"), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(server_sock, client_sock, "s2c"), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)
        except OSError:
            pass
        finally:
            for s in (client_sock, server_sock, self.listen_sock):
                if s:
                    try:
                        s.close()
                    except OSError:
                        pass

    def join(self) -> Tuple[int, int]:
        self._thread.join(timeout=10.0)
        return self.c2s_bytes, self.s2c_bytes


def wait_for_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"OpenSSL s_server did not open port {port} within {timeout}s")


def create_client_group_cnf(kex_group: str) -> Path:
    """Create a tiny OpenSSL config forcing TLS 1.3 Groups for `openssl s_time`."""
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    cnf_path = CERTS_DIR / f"client_{kex_group.lower()}.cnf"
    cnf_path.write_text(
        "openssl_conf = openssl_init\n\n"
        "[openssl_init]\n"
        "ssl_conf = ssl_sect\n\n"
        "[ssl_sect]\n"
        "system_default = system_default_sect\n\n"
        "[system_default_sect]\n"
        f"Groups = {kex_group}\n",
        encoding="utf-8",
    )
    return cnf_path


def benchmark_tls13_scenario(
    openssl_bin: str,
    label: str,
    category: str,
    kex_group: str,
    sig_alg: str,
    trials: int,
    trial_seconds: int,
) -> Dict:
    ca_crt, srv_crt, srv_key, cert_der_bytes = generate_cert_chain(openssl_bin, sig_alg)
    client_cnf = create_client_group_cnf(kex_group)
    srv_port = get_free_port()

    server_cmd = [
        openssl_bin, "s_server",
        "-accept", f"127.0.0.1:{srv_port}",
        "-cert", str(srv_crt),
        "-key", str(srv_key),
        "-tls1_3",
        "-groups", kex_group,
        "-www",
    ]
    server_proc = subprocess.Popen(
        server_cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        wait_for_port(srv_port)

        # 1. Measure exact TLS 1.3 handshake bytes through CountingTCPProxy
        proxy = CountingTCPProxy("127.0.0.1", srv_port)
        proxy.start()
        probe_res = subprocess.run(
            [
                openssl_bin, "s_client",
                "-connect", f"127.0.0.1:{proxy.listen_port}",
                "-tls1_3",
                "-groups", kex_group,
                "-CAfile", str(ca_crt),
            ],
            input="Q\n",
            capture_output=True,
            text=True,
            timeout=15,
        )
        c2s_bytes, s2c_bytes = proxy.join()

        if "Verify return code: 0 (ok)" not in probe_res.stdout:
            raise RuntimeError(
                f"TLS 1.3 verification failed for {label}!\nSTDOUT:\n{probe_res.stdout}\nSTDERR:\n{probe_res.stderr}"
            )

        neg_group_match = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", probe_res.stdout)
        neg_group = neg_group_match.group(1) if neg_group_match else kex_group

        # 2. Measure pure TLS 1.3 handshake throughput & latency using `openssl s_time`
        env = os.environ.copy()
        env["OPENSSL_CONF"] = str(client_cnf)

        latencies_ms: List[float] = []
        hps_list: List[float] = []
        total_conns = 0

        for _ in range(trials):
            res = subprocess.run(
                [
                    openssl_bin, "s_time",
                    "-connect", f"127.0.0.1:{srv_port}",
                    "-new",
                    "-tls1_3",
                    "-time", str(trial_seconds),
                    "-CAfile", str(ca_crt),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=trial_seconds + 15,
            )
            combined = res.stdout + "\n" + res.stderr
            # Format: "1234 connections in 2.00s; 617.00 connections/user sec, bytes read 0"
            m = re.search(r"(\d+)\s+connections\s+in\s+([\d.]+)\s*s", combined)
            if not m or int(m.group(1)) == 0:
                raise RuntimeError(f"openssl s_time failed for {label}:\n{combined}")
            conns = int(m.group(1))
            # Use wall-clock real time from the "in X real seconds" line if present, else the reported seconds
            m_real = re.search(r"(\d+)\s+connections\s+in\s+(\d+)\s+real\s+seconds", combined)
            secs = float(m_real.group(2)) if m_real and float(m_real.group(2)) > 0 else float(m.group(2))
            if secs <= 0:
                secs = float(trial_seconds)
            hps = conns / secs
            hps_list.append(hps)
            latencies_ms.append(1000.0 / hps)
            total_conns += conns

        lat_arr = np.array(latencies_ms, dtype=np.float64)
        hps_arr = np.array(hps_list, dtype=np.float64)
        mean_ms = float(np.mean(lat_arr))
        row = {
            "scenario": label,
            "category": category,
            "kex_group": kex_group,
            "negotiated_group": neg_group,
            "sig_algorithm": sig_alg,
            "server_cert_der_bytes": cert_der_bytes,
            "client_to_server_bytes": c2s_bytes,
            "server_to_client_bytes": s2c_bytes,
            "total_handshake_bytes": c2s_bytes + s2c_bytes,
            "total_handshakes": total_conns,
            "mean_ms": round(mean_ms, 3),
            "median_ms": round(float(np.median(lat_arr)), 3),
            "std_ms": round(float(np.std(lat_arr, ddof=1)) if len(lat_arr) > 1 else 0.0, 3),
            "p95_ms": round(float(np.percentile(lat_arr, 95)), 3),
            "handshakes_per_sec": round(float(np.mean(hps_arr)), 1),
        }
        print(
            f"  [TLS 1.3] {label:<30} | Cert={cert_der_bytes:>5}B | "
            f"Wire={c2s_bytes + s2c_bytes:>5}B (C->S:{c2s_bytes:>4}B, S->C:{s2c_bytes:>5}B) | "
            f"{row['handshakes_per_sec']:>6.1f} hs/s ({mean_ms:>5.2f} ms/hs, n={total_conns})"
        )
        return row
    finally:
        server_proc.terminate()
        try:
            server_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server_proc.kill()


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark real TLS 1.3 Handshakes (Classical vs Hybrid vs Pure PQC).")
    parser.add_argument("--trials", type=int, default=3, help="Number of s_time trials per scenario (default: 3)")
    parser.add_argument("--seconds", type=int, default=2, help="Duration of each s_time trial in seconds (default: 2)")
    args = parser.parse_args()

    openssl_bin = find_openssl()
    openssl_ver = verify_openssl_pqc(openssl_bin)

    print("=" * 94)
    print("REAL TLS 1.3 HANDSHAKE BENCHMARK (Classical vs Hybrid vs Pure PQC)")
    print(f"  OpenSSL : {openssl_ver}")
    print(f"  Binary  : {openssl_bin}")
    print(f"  Method  : openssl s_time ({args.trials} trials x {args.seconds}s per scenario) + TCP byte proxy")
    print("=" * 94)

    scenarios = [
        ("X25519 + ECDSA-P256", "Classical ECC", "X25519", "ECDSA-P256"),
        ("X25519 + RSA-2048", "Classical RSA", "X25519", "RSA-2048"),
        ("X25519 + RSA-3072", "Classical RSA", "X25519", "RSA-3072"),
        ("X25519MLKEM768 + ECDSA-P256", "Hybrid PQC", "X25519MLKEM768", "ECDSA-P256"),
        ("ML-KEM-512 + ML-DSA-44", "Pure PQC", "MLKEM512", "ML-DSA-44"),
        ("ML-KEM-768 + ML-DSA-65", "Pure PQC", "MLKEM768", "ML-DSA-65"),
        ("ML-KEM-1024 + ML-DSA-87", "Pure PQC", "MLKEM1024", "ML-DSA-87"),
    ]

    rows: List[Dict] = []
    for label, category, kex_group, sig_alg in scenarios:
        rows.append(benchmark_tls13_scenario(openssl_bin, label, category, kex_group, sig_alg, args.trials, args.seconds))

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_csv = RESULTS_DIR / "tls13_benchmark.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nSaved TLS 1.3 benchmark results to: {out_csv}")


if __name__ == "__main__":
    main()
