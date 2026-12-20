"""Sinh CA và chứng chỉ server (X.509 v3) cho từng thuật toán chữ ký. Khoá chỉ nằm trong certs/ (đã gitignore)."""
import subprocess

from ..config import CERT_TYPES, CERTS, OPENSSL

_CNF = """[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
[v3_ca]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:TRUE
keyUsage = critical, cRLSign, keyCertSign
[v3_server]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
"""


def _openssl(*args):
    r = subprocess.run([str(OPENSSL), *map(str, args)], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"openssl {args[0]} lỗi: {r.stderr}")
    return r.stdout


def ensure_chain(auth, tag=""):
    """Trả về (ca.crt, server.crt, server.key), tạo mới nếu chưa có. `tag` tạo chuỗi độc lập để kiểm thử."""
    keyopts = CERT_TYPES[auth][0]
    d = CERTS / f"{auth.lower()}{tag}"
    ca, cakey, crt, key, csr = (d / n for n in ("ca.crt", "ca.key", "server.crt", "server.key", "server.csr"))
    if not crt.exists():
        d.mkdir(parents=True, exist_ok=True)
        cnf = d / "openssl.cnf"
        cnf.write_text(_CNF)
        for k in (cakey, key):
            _openssl("genpkey", *keyopts, "-out", k)
            k.chmod(0o600)
        _openssl("req", "-x509", "-new", "-config", cnf, "-extensions", "v3_ca", "-key", cakey, "-out", ca, "-days", 365, "-subj", "/CN=Lab CA")
        _openssl("req", "-new", "-config", cnf, "-key", key, "-out", csr, "-subj", "/CN=localhost")
        _openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", cakey, "-extfile", cnf, "-extensions", "v3_server", "-out", crt, "-days", 365)
    return ca, crt, key
