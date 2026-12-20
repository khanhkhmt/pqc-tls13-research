"""Hai giao diện chung để thuật toán cổ điển và hậu lượng tử được kiểm thử, đo bằng CÙNG một đoạn mã.

Thiết lập khoá được mô tả theo vai trò trong TLS chứ không theo tên phép toán, vì ba họ
thuật toán có ngữ nghĩa khác nhau:

    vai trò          KEM          (EC)DH                 RSA-OAEP
    client_init      KeyGen       KeyGen                 KeyGen
    server_respond   Encaps       KeyGen + Derive        Encrypt(bí mật ngẫu nhiên)
    client_finish    Decaps       Derive                 Decrypt
"""
from abc import ABC, abstractmethod


class KeyExchange(ABC):
    name: str

    @abstractmethod
    def client_init(self) -> tuple[object, bytes]:
        """Trả về (trạng thái bí mật của client, dữ liệu gửi đi)."""

    @abstractmethod
    def server_respond(self, client_public: bytes) -> tuple[bytes, bytes]:
        """Trả về (bí mật chung phía server, dữ liệu gửi lại)."""

    @abstractmethod
    def client_finish(self, state: object, reply: bytes) -> bytes:
        """Trả về bí mật chung phía client."""


class SignatureScheme(ABC):
    name: str

    @abstractmethod
    def keygen(self) -> tuple[bytes, object]:
        """Trả về (public key dạng byte, private key)."""

    @abstractmethod
    def sign(self, private_key: object, message: bytes) -> bytes: ...

    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...
