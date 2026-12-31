/* kpm-monitor 开销基线探针（NDK 静态编译，aarch64）
 * 用法: aarch64-linux-android30-clang -static -Os -s -o bench_syscall tools/bench_syscall.c
 * 设备上: su 10167 /data/local/tmp/bench_syscall
 * 测 30 万次 read(/dev/null, 8B) 与 30 万次 getpid() 的平均纳秒数。
 */
#define _GNU_SOURCE
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <time.h>
#include <stdio.h>

static long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

int main(void) {
    const int N = 300000;
    int fd = open("/dev/null", O_RDONLY);
    char b[8];
    long long t0 = now_ns();
    for (int i = 0; i < N; i++) { ssize_t r = read(fd, b, sizeof b); (void)r; }
    long long t1 = now_ns();
    for (int i = 0; i < N; i++) { long r = syscall(SYS_getpid); (void)r; }
    long long t2 = now_ns();
    long long t3 = now_ns();
    for (int i = 0; i < N; i++) { int r = fcntl(fd, F_GETFL); (void)r; }
    long long t4 = now_ns();
    for (int i = 0; i < N; i++) { int r = ioctl(fd, 0x5401, 0); (void)r; }
    long long t5 = now_ns();
    close(fd);
    printf("read8  %d ops: %.1f ns/op\n", N, (double)(t1 - t0) / N);
    printf("getpid %d ops: %.1f ns/op\n", N, (double)(t2 - t1) / N);
    printf("fcntl  %d ops: %.1f ns/op\n", N, (double)(t4 - t3) / N);
    printf("ioctl  %d ops: %.1f ns/op\n", N, (double)(t5 - t4) / N);
    return 0;
}
