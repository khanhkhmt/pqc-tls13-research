"""RSA và ECC qua thư viện `cryptography`."""
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519

from ..interfaces import KeyExchange, SignatureScheme

_RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
_POINT = (serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
_SPKI = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class X25519(KeyExchange):
    name = "X25519"

    def client_init(self):
        sk = x25519.X25519PrivateKey.generate()
        return sk, sk.public_key().public_bytes(*_RAW)

    def server_respond(self, client_public):
        sk, pub = self.client_init()
        return self.client_finish(sk, client_public), pub

    def client_finish(self, state, reply):
        return state.exchange(x25519.X25519PublicKey.from_public_bytes(reply))


class ECDH(KeyExchange):
    def __init__(self, name, curve):
        self.name, self.curve = name, curve

    def client_init(self):
        sk = ec.generate_private_key(self.curve)
        return sk, sk.public_key().public_bytes(*_POINT)

    def server_respond(self, client_public):
        sk, pub = self.client_init()
        return self.client_finish(sk, client_public), pub

    def client_finish(self, state, reply):
        return state.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(self.curve, reply))


class RsaOaep(KeyExchange):
    """Vận chuyển khoá bằng RSA. TLS 1.3 đã bỏ kiểu này; chỉ có trong benchmark độc lập."""

    def __init__(self, bits):
        self.name, self.bits = f"RSA-{bits}-OAEP", bits
        self._pad = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    def client_init(self):
        sk = rsa.generate_private_key(65537, self.bits)
        return sk, sk.public_key().public_bytes(*_SPKI)

    def server_respond(self, client_public):
        secret = os.urandom(32)
        return secret, serialization.load_der_public_key(client_public).encrypt(secret, self._pad)

    def client_finish(self, state, reply):
        return state.decrypt(reply, self._pad)


class RsaPss(SignatureScheme):
    """Salt dài bằng giá trị băm, đúng yêu cầu của rsa_pss_rsae_sha256 trong TLS 1.3."""

    def __init__(self, bits):
        self.name, self.bits = f"RSA-{bits}-PSS", bits
        self._pad = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

    def keygen(self):
        sk = rsa.generate_private_key(65537, self.bits)
        return sk.public_key().public_bytes(*_SPKI), sk

    def sign(self, private_key, message):
        return private_key.sign(message, self._pad, hashes.SHA256())

    def verify(self, public_key, message, signature):
        try:
            serialization.load_der_public_key(public_key).verify(signature, message, self._pad, hashes.SHA256())
            return True
        except InvalidSignature:
            return False


class ECDSA(SignatureScheme):
    def __init__(self, name, curve, digest):
        self.name, self.curve, self._alg = name, curve, ec.ECDSA(digest)

    def keygen(self):
        sk = ec.generate_private_key(self.curve)
        return sk.public_key().public_bytes(*_POINT), sk

    def sign(self, private_key, message):
        return private_key.sign(message, self._alg)

    def verify(self, public_key, message, signature):
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(self.curve, public_key).verify(signature, message, self._alg)
            return True
        except InvalidSignature:
            return False


class Ed25519(SignatureScheme):
    name = "Ed25519"

    def keygen(self):
        sk = ed25519.Ed25519PrivateKey.generate()
        return sk.public_key().public_bytes(*_RAW), sk

    def sign(self, private_key, message):
        return private_key.sign(message)

    def verify(self, public_key, message, signature):
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except InvalidSignature:
            return False


KEX = [X25519(), ECDH("ECDH-P256", ec.SECP256R1()), ECDH("ECDH-P384", ec.SECP384R1()), RsaOaep(2048), RsaOaep(3072)]
SIG = [RsaPss(2048), RsaPss(3072), ECDSA("ECDSA-P256", ec.SECP256R1(), hashes.SHA256()),
       ECDSA("ECDSA-P384", ec.SECP384R1(), hashes.SHA384()), Ed25519()]
