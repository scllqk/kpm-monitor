/* 32 位 (AArch32) syscall 探针：验证 compat 钩子覆盖
 * NDK: armv7a-linux-androideabi30-clang -static -Os -s -o p2_probe32 tools/p2_probe32.c
 * 设备: su 10167 /data/local/tmp/p2_probe32
 */
#define _GNU_SOURCE
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <sys/ptrace.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

int main(void) {
    int fd = open("/proc/self/status", O_RDONLY);
    char buf[256];
    if (fd >= 0) { ssize_t r = read(fd, buf, sizeof buf); (void)r; close(fd); }
    int fd2 = open("/proc/self/maps", O_RDONLY);
    if (fd2 < 0) fd2 = open("/dev/null", O_RDONLY);
    if (fd2 >= 0) {
        struct iovec iov[2] = {{buf, 64}, {buf + 64, 64}};
        syscall(__NR_readv, fd2, iov, 2);
        syscall(__NR_preadv, fd2, iov, 1, (long)0);
        pread(fd2, buf, 64, 4096);                    /* aarch32 pread64 */
        { long rr = syscall(180, fd2, buf, 64, (long)0, (long)4096, (long)0);
          printf("pread64 syscall=%ld errno=%d\n", rr, errno); }
        ioctl(fd2, 0x5401, 0);
        fcntl(fd2, F_GETFL, 0);
        close(fd2);
    }
    /* v7.0.9: legacy AArch32 open(nr5) + getdents(nr141, 旧 linux_dirent 布局) */
    {
        int f3 = (int)syscall(5, "/proc/self/status", O_RDONLY, 0);
        if (f3 >= 0) close(f3);
        int dfd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
        if (dfd >= 0) { char dbuf[1024]; syscall(141, dfd, dbuf, (long)sizeof dbuf); close(dfd); }
    }
    /* v7.10.0: compat execveat（ENOENT 也会触发 before 钩子） */
    syscall(387, AT_FDCWD, "/nonexistent_kpm_probe", (long)0, (long)0, (long)0);
    void *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) mprotect(p, 4096, PROT_READ);
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (s >= 0) { getsockopt(s, SOL_SOCKET, SO_TYPE, &(int){0}, &(socklen_t){4}); close(s); }
    kill(getpid(), 0);
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    printf("probe32 done uid=%d\n", getuid());
    return 0;
}
