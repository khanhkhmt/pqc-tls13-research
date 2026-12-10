"""
Python ctypes wrapper for liboqs (Open Quantum Safe).
Automatically locates liboqs-9.dll / oqs.dll from the local `libs/` folder
or MSYS2 UCRT64 installation on Windows (no C compiler needed at runtime).
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import Tuple

OQS_SUCCESS = 0
OQS_ERROR = -1


def _find_liboqs_path() -> Path:
    """Locate the liboqs shared library on Windows (or Linux/macOS fallback)."""
    project_root = Path(__file__).resolve().parent.parent
    candidates = [
        project_root / "libs" / "liboqs-9.dll",
        project_root / "libs" / "oqs.dll",
        Path(r"C:\msys64\ucrt64\bin\liboqs-9.dll"),
        Path(r"C:\msys64\mingw64\bin\liboqs-9.dll"),
        Path(r"C:\Program Files (x86)\liboqs\bin\oqs.dll"),
        Path(r"C:\Program Files\liboqs\bin\oqs.dll"),
    ]

    env_path = os.environ.get("LIBOQS_DLL_PATH")
    if env_path:
        candidates.insert(0, Path(env_path))

    for path in candidates:
        if path.is_file():
            return path

    raise FileNotFoundError(
        "Không tìm thấy thư viện liboqs (liboqs-9.dll / oqs.dll).\n"
        "Hãy kiểm tra thư mục libs/ hoặc cài qua MSYS2:\n"
        "  pacman -S mingw-w64-ucrt-x86_64-liboqs\n"
        "Xem thêm hướng dẫn chi tiết trong README.md."
    )


class _OQS_KEM(ctypes.Structure):
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("ind_cca", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_ciphertext", ctypes.c_size_t),
        ("length_shared_secret", ctypes.c_size_t),
        ("length_keypair_seed", ctypes.c_size_t),
        ("length_encaps_seed", ctypes.c_size_t),
        ("keypair_derand", ctypes.c_void_p),
        ("keypair", ctypes.c_void_p),
        ("encaps_derand", ctypes.c_void_p),
        ("encaps", ctypes.c_void_p),
        ("decaps", ctypes.c_void_p),
    ]


class _OQS_SIG(ctypes.Structure):
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("euf_cma", ctypes.c_bool),
        ("suf_cma", ctypes.c_bool),
        ("sig_with_ctx_support", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_signature", ctypes.c_size_t),
        ("keypair", ctypes.c_void_p),
        ("sign", ctypes.c_void_p),
        ("sign_with_ctx_str", ctypes.c_void_p),
        ("verify", ctypes.c_void_p),
        ("verify_with_ctx_str", ctypes.c_void_p),
    ]


class LibOQS:
    """Thin singleton loader for liboqs C API."""

    _instance: "LibOQS | None" = None

    def __init__(self) -> None:
        self.dll_path = _find_liboqs_path()
        if hasattr(os, "add_dll_directory"):
            os.add_dll_directory(str(self.dll_path.parent))
        self.lib = ctypes.CDLL(str(self.dll_path))
        self._configure_prototypes()
        self.lib.OQS_init()

    @classmethod
    def get(cls) -> "LibOQS":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def _configure_prototypes(self) -> None:
        lib = self.lib

        lib.OQS_init.argtypes = []
        lib.OQS_init.restype = None

        lib.OQS_version.argtypes = []
        lib.OQS_version.restype = ctypes.c_char_p

        # KEM functions
        lib.OQS_KEM_alg_is_enabled.argtypes = [ctypes.c_char_p]
        lib.OQS_KEM_alg_is_enabled.restype = ctypes.c_int

        lib.OQS_KEM_new.argtypes = [ctypes.c_char_p]
        lib.OQS_KEM_new.restype = ctypes.POINTER(_OQS_KEM)

        lib.OQS_KEM_keypair.argtypes = [
            ctypes.POINTER(_OQS_KEM),
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.OQS_KEM_keypair.restype = ctypes.c_int

        lib.OQS_KEM_encaps.argtypes = [
            ctypes.POINTER(_OQS_KEM),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.OQS_KEM_encaps.restype = ctypes.c_int

        lib.OQS_KEM_decaps.argtypes = [
            ctypes.POINTER(_OQS_KEM),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.OQS_KEM_decaps.restype = ctypes.c_int

        lib.OQS_KEM_free.argtypes = [ctypes.POINTER(_OQS_KEM)]
        lib.OQS_KEM_free.restype = None

        # SIG functions
        lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
        lib.OQS_SIG_alg_is_enabled.restype = ctypes.c_int

        lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
        lib.OQS_SIG_new.restype = ctypes.POINTER(_OQS_SIG)

        lib.OQS_SIG_keypair.argtypes = [
            ctypes.POINTER(_OQS_SIG),
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.OQS_SIG_keypair.restype = ctypes.c_int

        lib.OQS_SIG_sign.argtypes = [
            ctypes.POINTER(_OQS_SIG),
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
        ]
        lib.OQS_SIG_sign.restype = ctypes.c_int

        lib.OQS_SIG_verify.argtypes = [
            ctypes.POINTER(_OQS_SIG),
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
        ]
        lib.OQS_SIG_verify.restype = ctypes.c_int

        lib.OQS_SIG_free.argtypes = [ctypes.POINTER(_OQS_SIG)]
        lib.OQS_SIG_free.restype = None

    @property
    def version(self) -> str:
        return self.lib.OQS_version().decode("utf-8")


class KeyEncapsulation:
    """Context manager for a liboqs KEM algorithm (e.g., ML-KEM-512/768/1024)."""

    def __init__(self, alg_name: str) -> None:
        self._oqs = LibOQS.get()
        self.alg_name = alg_name
        name_b = alg_name.encode("utf-8")
        if not self._oqs.lib.OQS_KEM_alg_is_enabled(name_b):
            raise ValueError(f"KEM algorithm '{alg_name}' is not enabled in liboqs.")
        self._kem = self._oqs.lib.OQS_KEM_new(name_b)
        if not self._kem:
            raise RuntimeError(f"Failed to initialize OQS_KEM for '{alg_name}'.")

        c = self._kem.contents
        self.nist_level: int = int(c.claimed_nist_level)
        self.length_public_key: int = int(c.length_public_key)
        self.length_secret_key: int = int(c.length_secret_key)
        self.length_ciphertext: int = int(c.length_ciphertext)
        self.length_shared_secret: int = int(c.length_shared_secret)

        # Pre-allocate reusable C buffers to minimize Python allocation noise
        self._pk_buf = ctypes.create_string_buffer(self.length_public_key)
        self._sk_buf = ctypes.create_string_buffer(self.length_secret_key)
        self._ct_buf = ctypes.create_string_buffer(self.length_ciphertext)
        self._ss_enc_buf = ctypes.create_string_buffer(self.length_shared_secret)
        self._ss_dec_buf = ctypes.create_string_buffer(self.length_shared_secret)

    def keygen_raw(self) -> None:
        rc = self._oqs.lib.OQS_KEM_keypair(self._kem, self._pk_buf, self._sk_buf)
        if rc != OQS_SUCCESS:
            raise RuntimeError(f"OQS_KEM_keypair failed for {self.alg_name}")

    def encaps_raw(self) -> None:
        rc = self._oqs.lib.OQS_KEM_encaps(
            self._kem, self._ct_buf, self._ss_enc_buf, self._pk_buf
        )
        if rc != OQS_SUCCESS:
            raise RuntimeError(f"OQS_KEM_encaps failed for {self.alg_name}")

    def decaps_raw(self) -> None:
        rc = self._oqs.lib.OQS_KEM_decaps(
            self._kem, self._ss_dec_buf, self._ct_buf, self._sk_buf
        )
        if rc != OQS_SUCCESS:
            raise RuntimeError(f"OQS_KEM_decaps failed for {self.alg_name}")

    def verify_roundtrip(self) -> bool:
        self.keygen_raw()
        self.encaps_raw()
        self.decaps_raw()
        return self._ss_enc_buf.raw == self._ss_dec_buf.raw

    def close(self) -> None:
        if getattr(self, "_kem", None):
            self._oqs.lib.OQS_KEM_free(self._kem)
            self._kem = None

    def __enter__(self) -> "KeyEncapsulation":
        return self

    def __exit__(self, *args) -> None:
        self.close()


class Signature:
    """Context manager for a liboqs Signature algorithm (e.g., ML-DSA-44/65/87)."""

    def __init__(self, alg_name: str) -> None:
        self._oqs = LibOQS.get()
        self.alg_name = alg_name
        name_b = alg_name.encode("utf-8")
        if not self._oqs.lib.OQS_SIG_alg_is_enabled(name_b):
            raise ValueError(f"SIG algorithm '{alg_name}' is not enabled in liboqs.")
        self._sig = self._oqs.lib.OQS_SIG_new(name_b)
        if not self._sig:
            raise RuntimeError(f"Failed to initialize OQS_SIG for '{alg_name}'.")

        c = self._sig.contents
        self.nist_level: int = int(c.claimed_nist_level)
        self.length_public_key: int = int(c.length_public_key)
        self.length_secret_key: int = int(c.length_secret_key)
        self.length_signature: int = int(c.length_signature)

        self._pk_buf = ctypes.create_string_buffer(self.length_public_key)
        self._sk_buf = ctypes.create_string_buffer(self.length_secret_key)
        self._sig_buf = ctypes.create_string_buffer(self.length_signature)
        self._sig_len = ctypes.c_size_t(0)

    def keygen_raw(self) -> None:
        rc = self._oqs.lib.OQS_SIG_keypair(self._sig, self._pk_buf, self._sk_buf)
        if rc != OQS_SUCCESS:
            raise RuntimeError(f"OQS_SIG_keypair failed for {self.alg_name}")

    def sign_raw(self, message: bytes) -> int:
        rc = self._oqs.lib.OQS_SIG_sign(
            self._sig,
            self._sig_buf,
            ctypes.byref(self._sig_len),
            message,
            len(message),
            self._sk_buf,
        )
        if rc != OQS_SUCCESS:
            raise RuntimeError(f"OQS_SIG_sign failed for {self.alg_name}")
        return int(self._sig_len.value)

    def verify_raw(self, message: bytes) -> bool:
        rc = self._oqs.lib.OQS_SIG_verify(
            self._sig,
            message,
            len(message),
            self._sig_buf,
            self._sig_len.value,
            self._pk_buf,
        )
        return rc == OQS_SUCCESS

    def verify_roundtrip(self, message: bytes = b"TLS 1.3 PQC Research Test") -> Tuple[bool, int]:
        self.keygen_raw()
        sig_len = self.sign_raw(message)
        ok = self.verify_raw(message)
        return ok, sig_len

    def close(self) -> None:
        if getattr(self, "_sig", None):
            self._oqs.lib.OQS_SIG_free(self._sig)
            self._sig = None

    def __enter__(self) -> "Signature":
        return self

    def __exit__(self, *args) -> None:
        self.close()
