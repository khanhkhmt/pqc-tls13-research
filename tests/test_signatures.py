"""Chữ ký hợp lệ phải qua; dữ liệu sửa, chữ ký sửa, sai khoá phải bị từ chối."""
import os

import pytest

from src import classical, pqc

ALL = classical.SIG + pqc.SIG
MSG = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + os.urandom(32)


@pytest.fixture(scope="module", params=ALL, ids=lambda s: s.name)
def signed(request):
    scheme = request.param
    public, private = scheme.keygen()
    return scheme, public, private, scheme.sign(private, MSG)


def test_valid_signature(signed):
    scheme, public, _, sig = signed
    assert scheme.verify(public, MSG, sig)


def test_modified_message(signed):
    scheme, public, _, sig = signed
    assert not scheme.verify(public, MSG[:-1] + bytes([MSG[-1] ^ 1]), sig)


@pytest.mark.parametrize("where", [0.0, 0.5, 1.0])
def test_modified_signature(signed, where):
    scheme, public, _, sig = signed
    i = int(where * (len(sig) - 1))
    assert not scheme.verify(public, MSG, sig[:i] + bytes([sig[i] ^ 1]) + sig[i + 1:])


def test_wrong_public_key(signed):
    scheme, _, _, sig = signed
    other_public, _ = scheme.keygen()
    assert not scheme.verify(other_public, MSG, sig)


@pytest.mark.parametrize("name,pk,sig", [("ML-DSA-44", 1312, 2420), ("ML-DSA-65", 1952, 3309), ("ML-DSA-87", 2592, 4627)])
def test_sizes_match_fips204_table2(name, pk, sig):
    scheme = next(s for s in pqc.SIG if s.name == name)
    public, private = scheme.keygen()
    assert (len(public), len(scheme.sign(private, MSG))) == (pk, sig)
