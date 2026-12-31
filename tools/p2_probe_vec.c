/* v7.10.0 向量读全量内容流探针（aarch64 静态）
 * NDK: aarch64-linux-android30-clang -static -Os -s -o p2_probe_vec tools/p2_probe_vec.c
 * 用法: p2_probe_vec <readv|preadv|preadv2|execveat> <file>
 * readv/preadv/preadv2 用 2 个 iov 分块把整个文件读完（顺序 offset，便于宿主拼流比对 sha256）。
 */
#define _GNU_SOURCE
#include <unistd.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "execveat")) {
        long r = syscall(SYS_execveat, AT_FDCWD, "/nonexistent_kpm_probe", NULL, NULL, 0);
        printf("execveat r=%ld errno=%d\n", r, errno);
        return 0;
    }
    if (!strcmp(argv[1], "pvmw")) {
        char src[16] = "kpmwrite-test", dst[16] = {0};
        struct iovec li = {src, 16}, ri = {dst, 16};
        long r = syscall(SYS_process_vm_writev, getpid(), &li, 1UL, &ri, 1UL, 0UL);
        printf("process_vm_writev r=%ld errno=%d\n", r, errno);
        return 0;
    }
    if (argc < 3) return 2;
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }
    char b1[1500], b2[2700];
    long total = 0;
    int mode = !strcmp(argv[1], "readv") ? 0 : (!strcmp(argv[1], "preadv") ? 1 : 2);
    for (;;) {
        struct iovec iov[2] = {{b1, sizeof b1}, {b2, sizeof b2}};
        ssize_t r;
        if (mode == 0) r = readv(fd, iov, 2);
        else if (mode == 1) r = preadv(fd, iov, 2, (off_t)total);
        else r = syscall(286, fd, iov, 2, (long)total, (long)0, (long)0);  /* 6 参: pos_l,pos_h,flags */
        if (r <= 0) break;
        total += r;
        if (r < (ssize_t)(sizeof b1 + sizeof b2)) {
            /* 最后一块：继续读直到 EOF */
        }
    }
    printf("%s bytes=%ld\n", argv[1], total);
    close(fd);
    return 0;
}
