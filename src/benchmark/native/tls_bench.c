/*
 * Client và server TLS 1.3 thật (libssl) ở hai tiến trình riêng, nối nhau qua TCP 127.0.0.1.
 *
 * Khác với `openssl s_time` của bản gốc: đo từng handshake một, kiểm tra lại từng handshake
 * (phiên bản, nhóm khoá, thuật toán CertificateVerify, chứng chỉ, resumption), và mỗi bên chỉ
 * được cấu hình ĐÚNG MỘT nhóm khoá + một thuật toán chữ ký nên không thể âm thầm fallback.
 *
 * --mode full     full handshake, không phát session ticket
 * --mode resume   PSK-DHE resumption, mỗi lần dùng ticket mới nhất
 * --mode app      như full, sau đó đo truyền dữ liệu ứng dụng
 * --mode inspect  một handshake có ghi lại từng thông điệp (JSON)
 * --mode demo     gửi/nhận một đoạn văn bản để trình diễn
 */
#include "common.h"
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CIPHER "TLS_AES_256_GCM_SHA384"
#define SMALL 1024
#define BULK (1024 * 1024)
#define ECHO_SETTLE 10   /* lượt echo bỏ qua sau lượt đầu */
#define ECHO_N 50        /* lượt echo lấy trung vị cho mỗi kết nối */

struct shared {                     /* server ghi, client đọc sau khi server đã đóng kết nối */
    volatile long done;
    long peak_rss_kb;
    struct { uint64_t hs_ns, cpu_ns; } s[];
};
static struct shared *sh;
static const char *group, *sigalg, *sigalgs, *host = "localhost", *mode;

/* ---------- đếm heap OpenSSL, chỉ dùng ở --mode inspect ---------- */
static long heap_now, heap_peak;
static void *cm(size_t n, const char *f, int l) { (void)f; (void)l; if (!n) return NULL; char *p = malloc(n + 16); if (!p) return NULL;
    *(size_t *)p = n; heap_now += (long)n; if (heap_now > heap_peak) heap_peak = heap_now; return p + 16; }
static void cf(void *q, const char *f, int l) { (void)f; (void)l; if (!q) return; char *p = (char *)q - 16; heap_now -= (long)*(size_t *)p; free(p); }
static void *cr(void *q, size_t n, const char *f, int l) { if (!q) return cm(n, f, l); if (!n) { cf(q, f, l); return NULL; }
    char *p = (char *)q - 16; size_t o = *(size_t *)p; p = realloc(p, n + 16); if (!p) return NULL;
    *(size_t *)p = n; heap_now += (long)n - (long)o; if (heap_now > heap_peak) heap_peak = heap_now; return p + 16; }

/* ---------- ghi lại kích thước từng thông điệp handshake ---------- */
static struct { int type, sent; size_t len; } msgs[64];
static int nmsgs, cv_scheme;
static void on_msg(int w, int ver, int ct, const void *buf, size_t len, SSL *s, void *arg) {
    (void)ver; (void)s; (void)arg;
    const unsigned char *b = buf;
    if (ct == SSL3_RT_HANDSHAKE && nmsgs < 64) {
        msgs[nmsgs].type = b[0]; msgs[nmsgs].sent = w; msgs[nmsgs++].len = len;
        if (b[0] == SSL3_MT_CERTIFICATE_VERIFY && len > 6) cv_scheme = b[4] << 8 | b[5];
    }
}

static SSL_CTX *make_ctx(int server) {
    SSL_CTX *c = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    CHECK(c);
    CHECK(SSL_CTX_set_min_proto_version(c, TLS1_3_VERSION) && SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_ciphersuites(c, CIPHER));
    CHECK(SSL_CTX_set1_groups_list(c, group));
    CHECK(SSL_CTX_set1_sigalgs_list(c, sigalgs));
    return c;
}

static int rd(SSL *s, unsigned char *b, size_t n) {
    size_t got = 0, r;
    while (got < n) { if (SSL_read_ex(s, b + got, n - got, &r) != 1) return 0; got += r; }
    return 1;
}

/* ---------- server ---------- */
static void server(int ls, const char *cert, const char *key, long total, int cpu) {
    pin_cpu(cpu);
    SSL_CTX *c = make_ctx(1);
    CHECK(SSL_CTX_use_certificate_chain_file(c, cert) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(c, key, SSL_FILETYPE_PEM) == 1 && SSL_CTX_check_private_key(c) == 1);
    int resume = !strcmp(mode, "resume");
    SSL_CTX_set_num_tickets(c, resume ? 1 : 0);
    if (!resume) SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
    CHECK(SSL_CTX_set_session_id_context(c, (const unsigned char *)"b", 1));
    unsigned char *buf = calloc(1, BULK);
    for (long i = 0; i < total; i++) {
        int fd = accept(ls, NULL, NULL), one = 1; CHECK(fd >= 0);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        SSL *s = SSL_new(c); CHECK(s && SSL_set_fd(s, fd));
        uint64_t c0 = cpu_ns(), t0 = now_ns();
        int ok = SSL_accept(s) == 1;
        sh->s[i].hs_ns = now_ns() - t0; sh->s[i].cpu_ns = cpu_ns() - c0;
        if (ok && rd(s, buf, 1)) {
            size_t w;
            if (buf[0] == 'A') {                     /* app: echo 1 KiB rồi gửi 1 MiB */
                for (int e = 0; e < 1 + ECHO_SETTLE + ECHO_N; e++)
                    if (!rd(s, buf, SMALL) || SSL_write_ex(s, buf, SMALL, &w) != 1) break;
                if (rd(s, buf, 1)) SSL_write_ex(s, buf, BULK, &w);
            } else if (buf[0] == 'D') {              /* demo: trả lời văn bản */
                size_t n; char out[700];
                if (SSL_read_ex(s, buf, 512, &n) == 1) {
                    buf[n] = 0;
                    printf("[server] nhan duoc : %s\n", buf); fflush(stdout);
                    int m = snprintf(out, sizeof out, "Server da nhan %zu byte: \"%s\"", n, buf);
                    SSL_write_ex(s, out, (size_t)m, &w);
                }
            } else SSL_write_ex(s, buf, 1, &w);      /* trả 1 byte, kèm ticket nếu là resume */
        }
        ERR_clear_error();
        struct rusage ru; getrusage(RUSAGE_SELF, &ru); sh->peak_rss_kb = ru.ru_maxrss;
        __sync_synchronize(); sh->done = i + 1;
        SSL_shutdown(s); SSL_free(s); close(fd);
    }
    SSL_CTX_free(c); free(buf);
    exit(0);
}

/* ---------- client ---------- */
static SSL_SESSION *ticket;
static int on_ticket(SSL *s, SSL_SESSION *n) { (void)s; SSL_SESSION_free(ticket); ticket = n; return 1; }

static int cmp_u64(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return (x > y) - (x < y); }

static const char *why = "";
static int verify_state(SSL *s, int want_resumed) {
    const char *g = SSL_get0_group_name(s), *sig = NULL;
    if (SSL_version(s) != TLS1_3_VERSION) { why = "khong phai TLS 1.3"; return 0; }
    if (!g || strcasecmp(g, group)) { why = "sai nhom khoa"; return 0; }
    if (strcmp(SSL_get_cipher_name(s), CIPHER)) { why = "sai cipher suite"; return 0; }
    if (SSL_get_verify_result(s) != X509_V_OK) { why = "chung chi khong hop le"; return 0; }
    if (SSL_session_reused(s) != want_resumed) { why = "sai trang thai resumption"; return 0; }
    if (!want_resumed) {
        if (!SSL_get0_peer_certificate(s)) { why = "khong co chung chi"; return 0; }
        if (SSL_get0_peer_signature_name(s, &sig) != 1 || !sig || strcasecmp(sig, sigalg)) { why = "sai thuat toan CertificateVerify"; return 0; }
    }
    return 1;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    mode = arg_str(argc, argv, "--mode", "full");
    group = arg_str(argc, argv, "--group", "X25519");
    sigalg = arg_str(argc, argv, "--sigalg", "ecdsa_secp256r1_sha256");
    sigalgs = arg_str(argc, argv, "--sigalgs", sigalg);        /* danh sách quảng bá (gồm cả chữ ký trên chứng chỉ) */
    const char *cgroup = arg_str(argc, argv, "--client-group", group), *csigs = arg_str(argc, argv, "--client-sigalgs", sigalgs);
    const char *cert = arg_str(argc, argv, "--cert", ""), *key = arg_str(argc, argv, "--key", ""), *ca = arg_str(argc, argv, "--ca", "");
    host = arg_str(argc, argv, "--host", host);
    const char *text = arg_str(argc, argv, "--text", "Xin chao TLS 1.3 hau luong tu!");
    long n = arg_long(argc, argv, "--n", 100), warm = arg_long(argc, argv, "--warmup", 20);
    int inspect = !strcmp(mode, "inspect"), demo = !strcmp(mode, "demo"), resume = !strcmp(mode, "resume"), app = !strcmp(mode, "app");
    if (inspect) CHECK(CRYPTO_set_mem_functions(cm, cr, cf));
    if (inspect || demo) { n = 1; warm = inspect ? 1 : 0; }
    long total = n + warm + (resume ? 1 : 0);

    sh = mmap(NULL, sizeof *sh + sizeof sh->s[0] * (size_t)total, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(sh != MAP_FAILED);
    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in ad = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof ad;
    CHECK(ls >= 0 && bind(ls, (void *)&ad, sizeof ad) == 0 && listen(ls, 64) == 0 && getsockname(ls, (void *)&ad, &al) == 0);
    pid_t pid = fork(); CHECK(pid >= 0);
    if (pid == 0) server(ls, cert, key, total, (int)arg_long(argc, argv, "--server-cpu", -1));
    close(ls);
    pin_cpu((int)arg_long(argc, argv, "--client-cpu", -1));

    const char *sgroup = group; group = cgroup; const char *ss = sigalgs; sigalgs = csigs;
    SSL_CTX *c = make_ctx(0); group = sgroup; sigalgs = ss;
    CHECK(SSL_CTX_load_verify_locations(c, ca, NULL) == 1);
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
    if (resume) { SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE); SSL_CTX_sess_set_new_cb(c, on_ticket); }

    unsigned char *buf = calloc(1, BULK);
    long fails = 0; uint64_t wall0 = 0;
    if (!inspect && !demo) printf("index,ok,tcp_connect_ns,client_hs_ns,server_hs_ns,client_cpu_ns,server_cpu_ns,bytes_c2s,bytes_s2c,app_first_rtt_ns,app_rtt_ns,bulk_ns\n");
    for (long i = 0; i < total; i++) {
        long rec = i - (total - n);                   /* < 0: làm nóng / lấy ticket đầu tiên */
        if (rec == 0) wall0 = now_ns();
        int want = resume && i > 0;
        int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0);
        uint64_t t0 = now_ns();
        CHECK(connect(fd, (void *)&ad, sizeof ad) == 0);
        uint64_t tcp = now_ns() - t0;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        SSL *s = SSL_new(c); CHECK(s && SSL_set_fd(s, fd) && SSL_set_tlsext_host_name(s, host) && SSL_set1_host(s, host));
        if (want) { CHECK(ticket); CHECK(SSL_set_session(s, ticket)); }
        long h0 = heap_now; if (inspect) { heap_peak = heap_now; if (rec == 0) { nmsgs = 0; SSL_set_msg_callback(s, on_msg); } }
        uint64_t c0 = cpu_ns(); t0 = now_ns();
        int ok = SSL_connect(s) == 1;
        uint64_t hs = now_ns() - t0, cpu = cpu_ns() - c0;
        uint64_t in = BIO_number_read(SSL_get_rbio(s)), out = BIO_number_written(SSL_get_wbio(s)), rtt = 0, first = 0, bulk = 0;
        if (!ok) { why = ERR_reason_error_string(ERR_peek_last_error()); if (!why) why = "ket noi bi dong"; if (inspect || demo) ERR_print_errors_fp(stderr); }
        else ok = verify_state(s, want);
        size_t w;
        if (ok && app) {
            SSL_write_ex(s, "A", 1, &w);
            /* Lượt đầu đo riêng: lúc đó server còn đang xử lý Finished nên số đo lẫn phần đuôi của handshake. */
            uint64_t e[ECHO_N];
            for (int k = 0; ok && k < 1 + ECHO_SETTLE + ECHO_N; k++) {
                t0 = now_ns(); ok = SSL_write_ex(s, buf, SMALL, &w) == 1 && rd(s, buf, SMALL);
                uint64_t d = now_ns() - t0;
                if (k == 0) first = d; else if (k > ECHO_SETTLE) e[k - 1 - ECHO_SETTLE] = d;
            }
            if (ok) { qsort(e, ECHO_N, sizeof e[0], cmp_u64); rtt = e[ECHO_N / 2]; }
            t0 = now_ns(); ok = ok && SSL_write_ex(s, "B", 1, &w) == 1 && rd(s, buf, BULK); bulk = now_ns() - t0;
        } else if (ok && demo) {
            X509 *x = SSL_get0_peer_certificate(s); const char *sn = NULL; SSL_get0_peer_signature_name(s, &sn);
            printf("[client] phien ban  : %s\n[client] nhom khoa  : %s\n[client] CertVerify : %s\n[client] cipher     : %s\n",
                   SSL_get_version(s), SSL_get0_group_name(s), sn, SSL_get_cipher_name(s));
            printf("[client] chung chi  : %d byte DER, xac minh OK voi CA va ten may '%s'\n", i2d_X509(x, NULL), host);
            printf("[client] handshake  : %.3f ms, gui %llu byte, nhan %llu byte\n", (double)hs / 1e6, (unsigned long long)out, (unsigned long long)in);
            printf("[client] gui        : %s\n", text); fflush(stdout);
            SSL_write_ex(s, "D", 1, &w); SSL_write_ex(s, text, strlen(text), &w);
            if (SSL_read_ex(s, buf, 1000, &w) == 1) { buf[w] = 0; printf("[client] nhan       : %s\n", buf); } else ok = 0;
        } else if (ok) ok = SSL_write_ex(s, "x", 1, &w) == 1 && rd(s, buf, 1);
        long hp = heap_peak - h0;
        if (inspect && rec == 0 && ok) {
            X509 *x = SSL_get0_peer_certificate(s); const char *sn = NULL; SSL_get0_peer_signature_name(s, &sn);
            unsigned char fin[1];
            printf("{\"version\":\"%s\",\"group\":\"%s\",\"peer_signature\":\"%s\",\"certificate_verify_scheme\":\"0x%04x\",\"cipher\":\"%s\",\"verify_result\":\"%s\","
                   "\"cert_der_bytes\":%d,\"cert_signature\":\"%s\",\"bytes_c2s\":%llu,\"bytes_s2c\":%llu,\"client_heap_peak_bytes\":%ld,\"finished_len\":%zu,\"messages\":[",
                   SSL_get_version(s), SSL_get0_group_name(s), sn, cv_scheme, SSL_get_cipher_name(s), X509_verify_cert_error_string(SSL_get_verify_result(s)),
                   i2d_X509(x, NULL), OBJ_nid2sn(X509_get_signature_nid(x)), (unsigned long long)out, (unsigned long long)in, hp, SSL_get_peer_finished(s, fin, 0));
            for (int m = 0; m < nmsgs; m++) printf("%s{\"type\":%d,\"from\":\"%s\",\"bytes\":%zu}", m ? "," : "", msgs[m].type, msgs[m].sent ? "client" : "server", msgs[m].len);
            printf("]}\n");
        }
        SSL_shutdown(s); SSL_free(s); close(fd);
        for (unsigned spin = 1; sh->done <= i; spin++) {   /* chờ bận: giữ xung nhịp ổn định giữa hai handshake */
            __builtin_ia32_pause();
            if (spin % 100000 == 0 && waitpid(pid, NULL, WNOHANG) == pid) DIE("server dung bat thuong: %s", why);
        }
        __sync_synchronize();
        if (!ok) { fails++; if (fails == 1) fprintf(stderr, "HANDSHAKE THAT BAI: %s\n", why); }
        if (rec >= 0 && !inspect && !demo)
            printf("%ld,%d,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n", rec, ok, (unsigned long long)tcp, (unsigned long long)hs, (unsigned long long)sh->s[i].hs_ns,
                   (unsigned long long)cpu, (unsigned long long)sh->s[i].cpu_ns, (unsigned long long)out, (unsigned long long)in,
                   (unsigned long long)first, (unsigned long long)rtt, (unsigned long long)bulk);
        ERR_clear_error();
    }
    uint64_t wall = now_ns() - wall0;
    struct rusage ru; getrusage(RUSAGE_SELF, &ru);
    waitpid(pid, NULL, 0);
    fprintf(stderr, "{\"n\":%ld,\"fails\":%ld,\"wall_ns\":%llu,\"client_peak_rss_kb\":%ld,\"server_peak_rss_kb\":%ld}\n", n, fails, (unsigned long long)wall, ru.ru_maxrss, sh->peak_rss_kb);
    return fails ? 2 : 0;
}
