"""Tính đúng đắn của thiết lập khoá, chạy chung cho RSA/ECC và ML-KEM."""
import pytest

from src import classical, pqc

ALL = classical.KEX + pqc.KEX
ids = [k.name for k in ALL]


@pytest.mark.parametrize("kex", ALL, ids=ids)
def test_both_sides_get_same_secret(kex):
    state, public = kex.client_init()
    secret_server, reply = kex.server_respond(public)
    assert kex.client_finish(state, reply) == secret_server
    assert len(secret_server) >= 32


@pytest.mark.parametrize("kex", ALL, ids=ids)
def test_secrets_are_fresh(kex):
    state, public = kex.client_init()
    assert kex.server_respond(public)[0] != kex.server_respond(public)[0]


@pytest.mark.parametrize("kex", pqc.KEX + classical.KEX[:3], ids=lambda k: k.name)
def test_wrong_private_key_gives_different_secret(kex):
    _, public = kex.client_init()
    other_state, _ = kex.client_init()
    secret, reply = kex.server_respond(public)
    assert kex.client_finish(other_state, reply) != secret


@pytest.mark.parametrize("kex", pqc.KEX, ids=lambda k: k.name)
def test_mlkem_implicit_rejection(kex):
    """Ciphertext bị sửa: FIPS 203 yêu cầu trả về khoá giả ngẫu nhiên, KHÔNG báo lỗi, và ổn định giữa các lần gọi."""
    state, public = kex.client_init()
    secret, ct = kex.server_respond(public)
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    first = kex.client_finish(state, bad)
    assert first != secret and len(first) == 32
    assert kex.client_finish(state, bad) == first


@pytest.mark.parametrize("kex", classical.KEX[3:], ids=lambda k: k.name)
def test_rsa_oaep_rejects_modified_ciphertext(kex):
    state, public = kex.client_init()
    _, ct = kex.server_respond(public)
    with pytest.raises(ValueError):
        kex.client_finish(state, ct[:-1] + bytes([ct[-1] ^ 1]))


@pytest.mark.parametrize("name,pk,ct", [("ML-KEM-512", 800, 768), ("ML-KEM-768", 1184, 1088), ("ML-KEM-1024", 1568, 1568)])
def test_sizes_match_fips203_table3(name, pk, ct):
    kex = next(k for k in pqc.KEX if k.name == name)
    _, public = kex.client_init()
    secret, reply = kex.server_respond(public)
    assert (len(public), len(reply), len(secret)) == (pk, ct, 32)
