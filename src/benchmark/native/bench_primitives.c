/*
 * Đo từng phép mật mã, mỗi lần đo là một mẫu riêng.
 *
 * Toàn bộ thuật toán (cổ điển lẫn hậu lượng tử) đi qua CÙNG một API (OpenSSL EVP),
 * cùng trình biên dịch, cùng đồng hồ. liboqs là backend thứ hai, chỉ dùng để đối chứng
 * xem kết luận về ML-KEM/ML-DSA có phụ thuộc vào bản cài đặt hay không.
 *
 * In ra stdout dạng CSV "op,index,ns"; kết quả kiểm tra tính đúng đắn làm chương trình
 * thoát với mã lỗi khác 0.
 */
#include "common.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <oqs/oqs.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/mman.h>

enum kind { KEM, ECDH_, RSA_OAEP, SIG };
struct alg {
    const char *name;      /* tên dùng trong báo cáo */
    enum kind kind;
    const char *evp;       /* tên khoá trong OpenSSL */
    const char *group;     /* đường cong (EC) */
    int bits;              /* RSA */
    const char *md;        /* hàm băm khi ký; NULL = thuật toán tự băm */
    const char *oqs;       /* tên trong liboqs */
};
static const struct alg ALGS[] = {
    {"ML-KEM-512", KEM, "ML-KEM-512", 0, 0, 0, "ML-KEM-512"},
    {"ML-KEM-768", KEM, "ML-KEM-768", 0, 0, 0, "ML-KEM-768"},
    {"ML-KEM-1024", KEM, "ML-KEM-1024", 0, 0, 0, "ML-KEM-1024"},
    {"X25519MLKEM768", KEM, "X25519MLKEM768", 0, 0, 0, 0},
    {"X25519", ECDH_, "X25519", 0, 0, 0, 0},
    {"ECDH-P256", ECDH_, "EC", "P-256", 0, 0, 0},
    {"ECDH-P384", ECDH_, "EC", "P-384", 0, 0, 0},
    {"RSA-2048-OAEP", RSA_OAEP, "RSA", 0, 2048, 0, 0},
    {"RSA-3072-OAEP", RSA_OAEP, "RSA", 0, 3072, 0, 0},
    {"ML-DSA-44", SIG, "ML-DSA-44", 0, 0, 0, "ML-DSA-44"},
    {"ML-DSA-65", SIG, "ML-DSA-65", 0, 0, 0, "ML-DSA-65"},
    {"ML-DSA-87", SIG, "ML-DSA-87", 0, 0, 0, "ML-DSA-87"},
    {"RSA-2048-PSS", SIG, "RSA", 0, 2048, "SHA256", 0},
    {"RSA-3072-PSS", SIG, "RSA", 0, 3072, "SHA256", 0},
    {"ECDSA-P256", SIG, "EC", "P-256", 0, "SHA256", 0},
    {"ECDSA-P384", SIG, "EC", "P-384", 0, "SHA384", 0},
    {"Ed25519", SIG, "ED25519", 0, 0, 0, 0},
};

/* ---------- Đếm bộ nhớ heap mà OpenSSL xin (chỉ bật ở chế độ --mode memory) ---------- */
static _Atomic long heap_now, heap_peak;
static void heap_add(long d) {
    long v = atomic_fetch_add(&heap_now, d) + d, p = atomic_load(&heap_peak);
    while (v > p && !atomic_compare_exchange_weak(&heap_peak, &p, v)) {}
}
#define HDR 16
static void *cnt_malloc(size_t n, const char *f, int l) {
    (void)f; (void)l;
    if (n == 0) return NULL;
    char *p = malloc(n + HDR);
    if (!p) return NULL;
    *(size_t *)p = n; heap_add((long)n);
    return p + HDR;
}
static void cnt_free(void *q, const char *f, int l) {
    (void)f; (void)l;
    if (!q) return;
    char *p = (char *)q - HDR;
    heap_add(-(long)*(size_t *)p);
    free(p);
}
static void *cnt_realloc(void *q, size_t n, const char *f, int l) {
    if (!q) return cnt_malloc(n, f, l);
    if (n == 0) { cnt_free(q, f, l); return NULL; }
    char *p = (char *)q - HDR;
    size_t old = *(size_t *)p;
    p = realloc(p, n + HDR);
    if (!p) return NULL;
    *(size_t *)p = n; heap_add((long)n - (long)old);
    return p + HDR;
}

/* ---------- Phép mật mã qua EVP ---------- */
static EVP_PKEY *evp_keygen(const struct alg *a) {
    EVP_PKEY *k = NULL;
    if (a->group) k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", a->group);
    else if (a->bits) k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)a->bits);
    else k = EVP_PKEY_Q_keygen(NULL, NULL, a->evp);
    CHECK(k);
    return k;
}

/* Khoá công khai ở dạng truyền trên đường dây. TLS dùng đúng hai hàm encoded_public_key này;
 * RSA không có dạng key share nên dùng SubjectPublicKeyInfo DER. */
static size_t pub_encode(const struct alg *a, EVP_PKEY *k, unsigned char **out) {
    *out = NULL;
    if (a->kind == RSA_OAEP) { int n = i2d_PUBKEY(k, out); CHECK(n > 0); return (size_t)n; }
    size_t n = EVP_PKEY_get1_encoded_public_key(k, out);
    CHECK(n > 0);
    return n;
}
static EVP_PKEY *pub_decode(const struct alg *a, EVP_PKEY *tmpl, const unsigned char *buf, size_t n) {
    EVP_PKEY *k;
    if (a->kind == RSA_OAEP) { const unsigned char *p = buf; k = d2i_PUBKEY(NULL, &p, (long)n); CHECK(k); return k; }
    if (!a->group) { k = EVP_PKEY_new_raw_public_key_ex(NULL, a->evp, NULL, buf, n); CHECK(k); return k; }
    k = EVP_PKEY_new(); CHECK(k);
    CHECK(EVP_PKEY_copy_parameters(k, tmpl) == 1);
    CHECK(EVP_PKEY_set1_encoded_public_key(k, buf, n) == 1);
    return k;
}

#define BUFSZ 8192
static void kem_encaps(EVP_PKEY *pub, unsigned char *ct, size_t *ctl, unsigned char *ss, size_t *ssl) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL);
    CHECK(c && EVP_PKEY_encapsulate_init(c, NULL) == 1);
    *ctl = BUFSZ; *ssl = 64;
    CHECK(EVP_PKEY_encapsulate(c, ct, ctl, ss, ssl) == 1);
    EVP_PKEY_CTX_free(c);
}
static void kem_decaps(EVP_PKEY *priv, const unsigned char *ct, size_t ctl, unsigned char *ss, size_t *ssl) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    CHECK(c && EVP_PKEY_decapsulate_init(c, NULL) == 1);
    *ssl = 64;
    CHECK(EVP_PKEY_decapsulate(c, ss, ssl, ct, ctl) == 1);
    EVP_PKEY_CTX_free(c);
}
static void dh_derive(EVP_PKEY *priv, EVP_PKEY *peer, unsigned char *ss, size_t *ssl) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    CHECK(c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1);
    *ssl = 64;
    CHECK(EVP_PKEY_derive(c, ss, ssl) == 1);
    EVP_PKEY_CTX_free(c);
}
static void oaep(EVP_PKEY *k, int enc, const unsigned char *in, size_t inl, unsigned char *out, size_t *outl) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    CHECK(c);
    CHECK((enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) == 1);
    CHECK(EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) == 1);
    CHECK(EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()) == 1);
    CHECK(EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256()) == 1);
    *outl = BUFSZ;
    CHECK((enc ? EVP_PKEY_encrypt(c, out, outl, in, inl) : EVP_PKEY_decrypt(c, out, outl, in, inl)) == 1);
    EVP_PKEY_CTX_free(c);
}

/* Một lượt thiết lập/vận chuyển khoá hoàn chỉnh theo đúng vai trò trong TLS:
 *   client: sinh khoá tạm, mã hoá public key      (RSA: client là bên có cặp khoá)
 *   server: giải mã public key, encaps | keygen+derive | OAEP-encrypt
 *   client: decaps | derive | OAEP-decrypt
 * Trả về 1 nếu hai bên có cùng bí mật. */
static int full_exchange(const struct alg *a, EVP_PKEY *tmpl, EVP_PKEY *static_key) {
    unsigned char *cpub, *spub = NULL, ct[BUFSZ], s1[BUFSZ], s2[BUFSZ];
    size_t cl, sl = 0, ctl = 0, l1 = 0, l2 = 0;
    EVP_PKEY *ck = static_key ? static_key : evp_keygen(a);
    cl = pub_encode(a, ck, &cpub);
    EVP_PKEY *peer = pub_decode(a, tmpl, cpub, cl);
    if (a->kind == KEM) {
        kem_encaps(peer, ct, &ctl, s1, &l1);
        kem_decaps(ck, ct, ctl, s2, &l2);
    } else if (a->kind == ECDH_) {
        EVP_PKEY *sk = evp_keygen(a);
        dh_derive(sk, peer, s1, &l1);
        sl = pub_encode(a, sk, &spub);
        EVP_PKEY *speer = pub_decode(a, tmpl, spub, sl);
        dh_derive(ck, speer, s2, &l2);
        EVP_PKEY_free(speer); EVP_PKEY_free(sk);
    } else {
        l1 = 32;
        CHECK(RAND_bytes(s1, 32) == 1);
        oaep(peer, 1, s1, 32, ct, &ctl);
        oaep(ck, 0, ct, ctl, s2, &l2);
    }
    OPENSSL_free(cpub); OPENSSL_free(spub);
    EVP_PKEY_free(peer);
    if (!static_key) EVP_PKEY_free(ck);
    return l1 == l2 && l1 > 0 && memcmp(s1, s2, l1) == 0;
}

/* ---------- Chữ ký ---------- */
static int opt_deterministic = 0;
static void sign_one(const struct alg *a, EVP_PKEY *k, const unsigned char *m, size_t ml, unsigned char *sig, size_t *sl) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    OSSL_PARAM p[] = {OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &opt_deterministic), OSSL_PARAM_construct_end()};
    int mldsa = strncmp(a->name, "ML-DSA", 6) == 0;
    CHECK(c && EVP_DigestSignInit_ex(c, &pc, a->md, NULL, NULL, k, mldsa ? p : NULL) == 1);
    if (a->bits) CHECK(EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) == 1 &&
                       EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, RSA_PSS_SALTLEN_DIGEST) == 1);
    *sl = BUFSZ;
    CHECK(EVP_DigestSign(c, sig, sl, m, ml) == 1);
    EVP_MD_CTX_free(c);
}
static int verify_one(const struct alg *a, EVP_PKEY *k, const unsigned char *m, size_t ml, const unsigned char *sig, size_t sl) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    CHECK(c && EVP_DigestVerifyInit_ex(c, &pc, a->md, NULL, NULL, k, NULL) == 1);
    if (a->bits) CHECK(EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) == 1 &&
                       EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, RSA_PSS_SALTLEN_DIGEST) == 1);
    int r = EVP_DigestVerify(c, sig, sl, m, ml);
    EVP_MD_CTX_free(c);
    ERR_clear_error();
    return r == 1;
}

/* Nội dung được ký trong CertificateVerify (RFC 8446/9846 mục 4.4.3):
 * 64 byte 0x20 + chuỗi ngữ cảnh + 0x00 + transcript hash (32 byte với SHA-256) = 130 byte. */
#define MSGLEN 130
static void tls_message(unsigned char *m, uint64_t counter) {
    memset(m, 0x20, 64);
    memcpy(m + 64, "TLS 1.3, server CertificateVerify", 34);   /* 33 ký tự + byte 0 */
    unsigned char c[8];
    for (int i = 0; i < 8; i++) c[i] = (unsigned char)(counter >> (8 * i));
    CHECK(EVP_Digest(c, 8, m + 98, NULL, EVP_sha256(), NULL) == 1);
}

/* ---------- Vòng đo ---------- */
static uint64_t *samples;
static void emit(const char *op, long n) {
    for (long i = 0; i < n; i++) printf("%s,%ld,%llu\n", op, i, (unsigned long long)samples[i]);
}
#define MEASURE(op, n, warm, setup, body, teardown) do { \
    for (long _i = -(long)(warm); _i < (long)(n); _i++) { \
        setup; uint64_t _t = now_ns(); body; _t = now_ns() - _t; teardown; \
        if (_i >= 0) samples[_i] = _t; } \
    emit(op, n); } while (0)

static void bench_evp(const struct alg *a, long n, long n_slow, long warm, int vary) {
    EVP_PKEY *tmpl = evp_keygen(a), *key = evp_keygen(a), *t = NULL;
    /* Sinh khoá RSA là tìm số nguyên tố ngẫu nhiên: chậm hàng trăm lần nên đo ít mẫu hơn. */
    long nk = a->bits ? n_slow : n, wk = a->bits ? 2 : warm;
    MEASURE("keygen", nk, wk, , t = evp_keygen(a), EVP_PKEY_free(t));

    if (a->kind != SIG) {
        unsigned char *pb, ct[BUFSZ], s1[BUFSZ], s2[BUFSZ];
        size_t pl = pub_encode(a, key, &pb), ctl, l1, l2;
        EVP_PKEY *peer = pub_decode(a, tmpl, pb, pl), *other = evp_keygen(a);
        if (a->kind == KEM) {
            MEASURE("encaps", n, warm, , kem_encaps(peer, ct, &ctl, s1, &l1), );
            MEASURE("decaps", n, warm, kem_encaps(peer, ct, &ctl, s1, &l1), kem_decaps(key, ct, ctl, s2, &l2),
                    CHECK(l1 == l2 && memcmp(s1, s2, l1) == 0));
        } else if (a->kind == ECDH_) {
            unsigned char *ob; size_t ol = pub_encode(a, other, &ob);
            EVP_PKEY *opeer = pub_decode(a, tmpl, ob, ol);
            dh_derive(other, peer, s1, &l1);
            MEASURE("derive", n, warm, , dh_derive(key, opeer, s2, &l2), CHECK(l1 == l2 && memcmp(s1, s2, l1) == 0));
            OPENSSL_free(ob); EVP_PKEY_free(opeer);
        } else {
            CHECK(RAND_bytes(s1, 32) == 1);
            MEASURE("encrypt", n, warm, , oaep(peer, 1, s1, 32, ct, &ctl), );
            MEASURE("decrypt", n, warm, oaep(peer, 1, s1, 32, ct, &ctl), oaep(key, 0, ct, ctl, s2, &l2),
                    CHECK(l2 == 32 && memcmp(s1, s2, 32) == 0));
            /* Khoá RSA dùng lại (không có forward secrecy) */
            int ok;
            MEASURE("exchange_static", n, warm, , ok = full_exchange(a, tmpl, key), CHECK(ok));
        }
        int ok;
        MEASURE("exchange", nk, wk, , ok = full_exchange(a, tmpl, NULL), CHECK(ok));
        OPENSSL_free(pb); EVP_PKEY_free(peer); EVP_PKEY_free(other);
    } else {
        unsigned char m[MSGLEN], sig[BUFSZ]; size_t sl; uint64_t ctr = 0; int ok;
        tls_message(m, 0);
        MEASURE("sign", n, warm, if (vary) tls_message(m, ++ctr), sign_one(a, key, m, MSGLEN, sig, &sl),
                CHECK(verify_one(a, key, m, MSGLEN, sig, sl)));
        MEASURE("verify", n, warm, , ok = verify_one(a, key, m, MSGLEN, sig, sl), CHECK(ok));
    }
    EVP_PKEY_free(tmpl); EVP_PKEY_free(key);
}

static void bench_oqs(const struct alg *a, long n, long warm, int vary) {
    if (!a->oqs) DIE("%s khong co trong liboqs", a->name);
    unsigned char m[MSGLEN]; tls_message(m, 0);
    uint64_t ctr = 0;
    if (a->kind == KEM) {
        OQS_KEM *k = OQS_KEM_new(a->oqs); CHECK(k);
        unsigned char *pk = malloc(k->length_public_key), *sk = malloc(k->length_secret_key), *ct = malloc(k->length_ciphertext), s1[64], s2[64];
        OQS_STATUS r;
        MEASURE("keygen", n, warm, , r = OQS_KEM_keypair(k, pk, sk), CHECK(r == OQS_SUCCESS));
        MEASURE("encaps", n, warm, , r = OQS_KEM_encaps(k, ct, s1, pk), CHECK(r == OQS_SUCCESS));
        MEASURE("decaps", n, warm, CHECK(OQS_KEM_encaps(k, ct, s1, pk) == OQS_SUCCESS), r = OQS_KEM_decaps(k, s2, ct, sk),
                CHECK(r == OQS_SUCCESS && memcmp(s1, s2, k->length_shared_secret) == 0));
        MEASURE("exchange", n, warm, , (r = OQS_KEM_keypair(k, pk, sk), OQS_KEM_encaps(k, ct, s1, pk), OQS_KEM_decaps(k, s2, ct, sk)),
                CHECK(memcmp(s1, s2, k->length_shared_secret) == 0));
        free(pk); free(sk); free(ct); OQS_KEM_free(k);
    } else {
        OQS_SIG *s = OQS_SIG_new(a->oqs); CHECK(s);
        unsigned char *pk = malloc(s->length_public_key), *sk = malloc(s->length_secret_key), *sig = malloc(s->length_signature);
        size_t sl; OQS_STATUS r;
        MEASURE("keygen", n, warm, , r = OQS_SIG_keypair(s, pk, sk), CHECK(r == OQS_SUCCESS));
        MEASURE("sign", n, warm, if (vary) tls_message(m, ++ctr), r = OQS_SIG_sign(s, sig, &sl, m, MSGLEN, sk),
                CHECK(r == OQS_SUCCESS && OQS_SIG_verify(s, m, MSGLEN, sig, sl, pk) == OQS_SUCCESS));
        MEASURE("verify", n, warm, , r = OQS_SIG_verify(s, m, MSGLEN, sig, sl, pk), CHECK(r == OQS_SUCCESS));
        free(pk); free(sk); free(sig); OQS_SIG_free(s);
    }
}

/* ---------- Kích thước đối tượng (byte thật lấy từ thư viện, không chép từ tài liệu) ---------- */
static void print_sizes(const struct alg *a) {
    EVP_PKEY *k = evp_keygen(a);
    unsigned char *pub = NULL, *der = NULL, buf[BUFSZ], ss[BUFSZ], sig[BUFSZ], m[MSGLEN];
    size_t pubraw = 0, privraw = 0, ct = 0, sec = 0, smin = (size_t)-1, smax = 0;
    /* Nhóm lai X25519MLKEM768 chỉ tồn tại trong TLS, không có OID nên không có dạng DER: ghi 0 = N/A. */
    int hybrid = !strcmp(a->name, "X25519MLKEM768"), spki = 0, pkcs8 = 0;
    if (!hybrid) {
        PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(k); CHECK(p8);
        spki = i2d_PUBKEY(k, &pub); pkcs8 = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);
        CHECK(spki > 0 && pkcs8 > 0);
        PKCS8_PRIV_KEY_INFO_free(p8);
    }
    if (a->bits) { pubraw = (size_t)spki; privraw = (size_t)pkcs8; }
    else if (a->group) {
        unsigned char *e; pubraw = EVP_PKEY_get1_encoded_public_key(k, &e); OPENSSL_free(e);
        privraw = (size_t)(EVP_PKEY_get_bits(k) + 7) / 8;
    } else {
        CHECK(EVP_PKEY_get_raw_public_key(k, NULL, &pubraw) == 1);
        CHECK(EVP_PKEY_get_raw_private_key(k, NULL, &privraw) == 1);
    }
    if (a->kind == KEM) { EVP_PKEY *p = pub_decode(a, NULL, (pub_encode(a, k, &pub), pub), pubraw); kem_encaps(p, buf, &ct, ss, &sec); }
    if (a->kind == ECDH_) { dh_derive(k, k, ss, &sec); ct = pubraw; }
    if (a->kind == RSA_OAEP) { memset(ss, 7, 32); oaep(k, 1, ss, 32, buf, &ct); sec = 32; }
    if (a->kind == SIG) for (int i = 0; i < 400; i++) {
        size_t sl; tls_message(m, (uint64_t)i); sign_one(a, k, m, MSGLEN, sig, &sl);
        if (sl < smin) smin = sl;
        if (sl > smax) smax = sl;
    }
    printf("{\"algorithm\":\"%s\",\"public_key\":%zu,\"private_key\":%zu,\"spki_der\":%d,\"pkcs8_der\":%d,"
           "\"ciphertext_or_share\":%zu,\"shared_secret\":%zu,\"signature_min\":%zu,\"signature_max\":%zu,"
           "\"openssl_security_bits\":%d}\n",
           a->name, pubraw, privraw, spki, pkcs8, ct, sec, smax ? smin : 0, smax,
           EVP_PKEY_get_security_bits(k));
}

/* ---------- Bộ nhớ native: tô màu stack + đếm heap của OpenSSL ---------- */
#define STK (1024 * 1024)
struct job { const struct alg *a; const char *op; EVP_PKEY *key, *peer; unsigned char *m, *sig, *ct; size_t sl, ctl; };
static void *run_job(void *v) {
    struct job *j = v; unsigned char s[64]; size_t l;
    if (!j->op) return NULL;                                   /* lượt rỗng: đo phần nền của luồng */
    if (!strcmp(j->op, "keygen")) EVP_PKEY_free(evp_keygen(j->a));
    else if (!strcmp(j->op, "encaps")) { unsigned char c[2048]; size_t cl; kem_encaps(j->peer, c, &cl, s, &l); }
    else if (!strcmp(j->op, "decaps")) kem_decaps(j->key, j->ct, j->ctl, s, &l);
    else if (!strcmp(j->op, "derive")) dh_derive(j->key, j->peer, s, &l);
    else if (!strcmp(j->op, "encrypt")) { unsigned char c[512]; size_t cl; oaep(j->peer, 1, j->m, 32, c, &cl); }
    else if (!strcmp(j->op, "decrypt")) { unsigned char c[512]; size_t cl; oaep(j->key, 0, j->ct, j->ctl, c, &cl); }
    else if (!strcmp(j->op, "sign")) sign_one(j->a, j->key, j->m, MSGLEN, j->sig, &j->sl);
    else if (!strcmp(j->op, "verify")) CHECK(verify_one(j->a, j->key, j->m, MSGLEN, j->sig, j->sl));
    return NULL;
}
static size_t stack_used(struct job *j, long *heap) {
    unsigned char *stk = mmap(NULL, STK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(stk != MAP_FAILED);
    memset(stk, 0xA5, STK);
    pthread_attr_t at; pthread_t th;
    pthread_attr_init(&at); CHECK(pthread_attr_setstack(&at, stk, STK) == 0);
    long base = atomic_load(&heap_now); atomic_store(&heap_peak, base);
    CHECK(pthread_create(&th, &at, run_job, j) == 0);
    pthread_join(th, NULL);
    *heap = atomic_load(&heap_peak) - base;
    size_t i = 0; while (i < STK && stk[i] == 0xA5) i++;
    CHECK(i > 4096);                                           /* stack không tràn */
    munmap(stk, STK);
    return STK - i;
}
static void print_memory(const struct alg *a) {
    static unsigned char m[MSGLEN], sig[BUFSZ], ct[BUFSZ], ss[64]; size_t l;
    struct job j = {.a = a, .m = m, .sig = sig, .ct = ct};
    tls_message(m, 0);
    j.key = evp_keygen(a);
    unsigned char *pb = NULL; size_t pl = 0;
    if (a->kind != SIG) { pl = pub_encode(a, j.key, &pb); j.peer = pub_decode(a, j.key, pb, pl); }
    if (a->kind == KEM) kem_encaps(j.peer, ct, &j.ctl, ss, &l);
    if (a->kind == RSA_OAEP) oaep(j.peer, 1, m, 32, ct, &j.ctl);
    static const char *ops[4][4] = {{"keygen", "encaps", "decaps"}, {"keygen", "derive"}, {"keygen", "encrypt", "decrypt"}, {"keygen", "sign", "verify"}};
    long h;
    for (const char **op = ops[a->kind]; *op; op++) { j.op = *op; stack_used(&j, &h); }   /* làm nóng: nạp provider, cấp phát một lần */
    j.op = NULL; size_t base = stack_used(&j, &h);
    for (const char **op = ops[a->kind]; *op; op++) {
        size_t best = 0; long hb = 0;
        for (int r = 0; r < 20; r++) { j.op = *op; size_t s = stack_used(&j, &h); if (s > best) best = s; if (h > hb) hb = h; }
        printf("%s,%s,%zu,%ld\n", a->name, *op, best - base, hb);
    }
}

/* ---------- Thí nghiệm rejection sampling ----------
 * Khoá từ seed cho trước, ký deterministic nhiều thông điệp khác nhau. Mỗi thông điệp được ký
 * `rep` lần; vì deterministic nên số vòng lặp của mọi lần là như nhau, trung vị loại nhiễu hệ thống.
 * In kèm SHA-256 chữ ký để đối chiếu từng byte với bản cài đặt tham chiếu có đếm vòng lặp. */
static void rejection(const struct alg *a, long n, long rep, long warm) {
    unsigned char seed[32], m[MSGLEN], sig[BUFSZ], h[32]; size_t sl;
    for (int i = 0; i < 32; i++) seed[i] = (unsigned char)i;
    OSSL_PARAM p[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed, 32), OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, a->evp, NULL); EVP_PKEY *k = NULL;
    CHECK(c && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_CTX_set_params(c, p) == 1 && EVP_PKEY_generate(c, &k) == 1);
    opt_deterministic = 1;
    for (long i = 0; i < warm; i++) { tls_message(m, (uint64_t)i); sign_one(a, k, m, MSGLEN, sig, &sl); }
    for (long i = 0; i < n; i++) {
        tls_message(m, (uint64_t)i);
        for (long r = 0; r < rep; r++) {
            uint64_t t = now_ns(); sign_one(a, k, m, MSGLEN, sig, &sl); t = now_ns() - t;
            samples[r] = t;
        }
        CHECK(EVP_Digest(sig, sl, h, NULL, EVP_sha256(), NULL) == 1);
        printf("%ld,", i); for (int b = 0; b < 32; b++) printf("%02x", h[b]);
        for (long r = 0; r < rep; r++) printf(",%llu", (unsigned long long)samples[r]);
        putchar('\n');
    }
    EVP_PKEY_free(k); EVP_PKEY_CTX_free(c);
}

int main(int argc, char **argv) {
    const char *name = arg_str(argc, argv, "--alg", ""), *mode = arg_str(argc, argv, "--mode", "bench");
    if (!strcmp(mode, "memory") && !CRYPTO_set_mem_functions(cnt_malloc, cnt_realloc, cnt_free)) DIE("khong gan duoc bo dem heap");
    pin_cpu((int)arg_long(argc, argv, "--cpu", -1));
    long n = arg_long(argc, argv, "--n", 1000), slow = arg_long(argc, argv, "--n-slow", 20), warm = arg_long(argc, argv, "--warmup", 100);
    int vary = (int)arg_long(argc, argv, "--vary-message", 0);
    opt_deterministic = (int)arg_long(argc, argv, "--deterministic", 0);
    samples = calloc((size_t)(n > 1000 ? n : 1000), sizeof *samples); CHECK(samples);
    if (!strcmp(mode, "version")) { printf("%s|%s|%s\n", OpenSSL_version(OPENSSL_VERSION), OQS_version(), __VERSION__); return 0; }
    for (size_t i = 0; i < sizeof ALGS / sizeof *ALGS; i++) {
        const struct alg *a = &ALGS[i];
        if (!strcmp(mode, "sizes")) { print_sizes(a); continue; }
        if (!strcmp(mode, "memory") && !*name) { print_memory(a); continue; }
        if (strcmp(a->name, name)) continue;
        if (!strcmp(mode, "rejection")) rejection(a, n, arg_long(argc, argv, "--rep", 21), warm);
        else if (!strcmp(arg_str(argc, argv, "--backend", "openssl"), "liboqs")) { OQS_init(); bench_oqs(a, n, warm, vary); }
        else bench_evp(a, n, slow, warm, vary);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (*name) DIE("khong biet thuat toan %s", name);
    return 0;
}
