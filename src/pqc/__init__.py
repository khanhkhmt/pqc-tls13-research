"""ML-KEM và ML-DSA qua `liboqs-python`, cùng giao diện với src/classical."""
import os
import sys

from ..config import DEPS, ROOT
from ..interfaces import KeyExchange, SignatureScheme

if sys.platform == "win32":
    # Dùng lại DLL mà nhóm đã đóng gói để máy Windows không cần tự biên dịch.
    _dll = ROOT / "notebooks" / "legacy_windows" / "libs"
    os.environ["PATH"] = f"{_dll}{os.pathsep}{os.environ.get('PATH', '')}"
    os.add_dll_directory(str(_dll))
elif (DEPS / "liboqs").is_dir():
    os.environ.setdefault("OQS_INSTALL_PATH", str(DEPS / "liboqs"))

import oqs  # noqa: E402  (phải đặt sau khi chỉ đường dẫn thư viện)


class MLKEM(KeyExchange):
    def __init__(self, name):
        self.name = name

    def client_init(self):
        kem = oqs.KeyEncapsulation(self.name)
        return kem, kem.generate_keypair()

    def server_respond(self, client_public):
        with oqs.KeyEncapsulation(self.name) as kem:
            ciphertext, secret = kem.encap_secret(client_public)
        return secret, ciphertext

    def client_finish(self, state, reply):
        return state.decap_secret(reply)


class MLDSA(SignatureScheme):
    def __init__(self, name):
        self.name = name

    def keygen(self):
        signer = oqs.Signature(self.name)
        return signer.generate_keypair(), signer

    def sign(self, private_key, message):
        return private_key.sign(message)

    def verify(self, public_key, message, signature):
        with oqs.Signature(self.name) as verifier:
            return verifier.verify(message, signature, public_key)


KEX = [MLKEM(n) for n in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")]
SIG = [MLDSA(n) for n in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")]
