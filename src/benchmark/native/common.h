/* Tiện ích dùng chung cho các chương trình đo: đồng hồ, ghim CPU, báo lỗi. */
#ifndef PQC_BENCH_COMMON_H
#define PQC_BENCH_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/err.h>

#define DIE(...) do { \
    fprintf(stderr, "LOI %s:%d: ", __FILE__, __LINE__); \
    fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); \
    ERR_print_errors_fp(stderr); exit(1); } while (0)
#define CHECK(cond) do { if (!(cond)) DIE("that bai: %s", #cond); } while (0)

/* CLOCK_MONOTONIC_RAW: không bị NTP chỉnh tốc độ, phân giải ~ns trên x86-64. */
static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static inline uint64_t cpu_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static inline void pin_cpu(int cpu) {
    if (cpu < 0) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set) != 0)
        DIE("khong ghim duoc CPU %d: %s", cpu, strerror(errno));
}

/* Lấy giá trị tham số dạng "--ten gia_tri". */
static inline const char *arg_str(int argc, char **argv, const char *name, const char *dflt) {
    for (int i = 1; i + 1 < argc; i++)
        if (strcmp(argv[i], name) == 0) return argv[i + 1];
    return dflt;
}
static inline long arg_long(int argc, char **argv, const char *name, long dflt) {
    const char *s = arg_str(argc, argv, name, NULL);
    return s ? strtol(s, NULL, 10) : dflt;
}
#endif
