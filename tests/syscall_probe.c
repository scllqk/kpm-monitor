// syscall_probe: 触发 kpm-monitor 各 hook 的最小 syscall 序列（aarch64 静态二进制）
// 用法: syscall_probe <cmd>；cmd ∈ sendto|ptrace|mincore|kcmp|pidfd|sigqueue|tgsigqueue|tkill|tgkill|personality|prctl|statx|all
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#ifndef __NR_pidfd_send_signal
#define __NR_pidfd_send_signal 424
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_kcmp
#define __NR_kcmp 272
#endif
#ifndef __NR_mincore
#define __NR_mincore 232
#endif
#ifndef __NR_rt_sigqueueinfo
#define __NR_rt_sigqueueinfo 138
#endif
#ifndef __NR_rt_tgsigqueueinfo
#define __NR_rt_tgsigqueueinfo 240
#endif
#ifndef __NR_tkill
#define __NR_tkill 130
#endif
#ifndef __NR_tgkill
#define __NR_tgkill 131
#endif
#ifndef __NR_personality
#define __NR_personality 92
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif

static void do_sendto(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(9);
    sa.sin_addr.s_addr = inet_addr("127.0.0.1");
    ssize_t r = sendto(fd, "hi", 2, 0, (struct sockaddr *)&sa, sizeof(sa));
    printf("sendto=%zd errno=%d\n", r, errno);
    close(fd);
}

static void do_ptrace(void) {
    pid_t c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        _exit(0);
    }
    int st = 0;
    waitpid(c, &st, 0);
    ptrace(PTRACE_CONT, c, 0, 0);
    waitpid(c, &st, 0);
    printf("ptrace done\n");
}

static void do_mincore(void) {
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return; }
    *(volatile char *)p = 1;
    unsigned char vec[2] = {0, 0};
    long r = syscall(__NR_mincore, p, (size_t)4096, vec);
    printf("mincore=%ld errno=%d\n", r, errno);
    munmap(p, 4096);
}

static void do_kcmp(void) {
    pid_t c = fork();
    if (c == 0) { sleep(1); _exit(0); }
    long r = syscall(__NR_kcmp, getpid(), c, 1 /*KCMP_VM*/, 0UL, 0UL);
    printf("kcmp=%ld errno=%d\n", r, errno);
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
}

static void do_pidfd(void) {
    pid_t c = fork();
    if (c == 0) { sleep(2); _exit(0); }
    long pfd = syscall(__NR_pidfd_open, c, 0);
    long r = syscall(__NR_pidfd_send_signal, (int)pfd, SIGCONT, NULL, 0);
    printf("pidfd=%ld pidfd_send_signal=%ld errno=%d\n", pfd, r, errno);
    if (pfd >= 0) close((int)pfd);
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
}

static void do_sigqueue(void) {
    signal(SIGUSR1, SIG_IGN);
    union sigval v;
    v.sival_int = 42;
    int r = sigqueue(getpid(), SIGUSR1, v);
    printf("sigqueue=%d errno=%d\n", r, errno);
}

static void do_tgsigqueue(void) {
    signal(SIGUSR1, SIG_IGN);
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_QUEUE;
    si.si_pid = getpid();
    si.si_uid = getuid();
    si.si_value.sival_int = 43;
    long r = syscall(__NR_rt_tgsigqueueinfo, getpid(), (pid_t)syscall(SYS_gettid), SIGUSR1, &si);
    printf("rt_tgsigqueueinfo=%ld errno=%d\n", r, errno);
}

static void do_tkill(void) {
    signal(SIGUSR1, SIG_IGN);
    long r = syscall(__NR_tkill, (pid_t)syscall(SYS_gettid), SIGUSR1);
    printf("tkill=%ld errno=%d\n", r, errno);
}

static void do_tgkill(void) {
    signal(SIGUSR1, SIG_IGN);
    long r = syscall(__NR_tgkill, getpid(), (pid_t)syscall(SYS_gettid), SIGUSR1);
    printf("tgkill=%ld errno=%d\n", r, errno);
}

static void do_personality(void) {
    long r = syscall(__NR_personality, 0xffffffffUL);
    printf("personality=%ld errno=%d\n", r, errno);
}

static void do_prctl(void) {
    long r = syscall(SYS_prctl, PR_GET_DUMPABLE, 0, 0, 0, 0);
    printf("prctl=%ld errno=%d\n", r, errno);
}

static void do_statx(void) {
    char buf[256];
    memset(buf, 0, sizeof(buf));
    long r = syscall(__NR_statx, AT_FDCWD, "/proc/self/status", 0, 0x7ff, buf);
    printf("statx=%ld errno=%d\n", r, errno);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <cmd>\n", argv[0]); return 2; }
    const char *cmd = argv[1];
    if (!strcmp(cmd, "sendto")) do_sendto();
    else if (!strcmp(cmd, "ptrace")) do_ptrace();
    else if (!strcmp(cmd, "mincore")) do_mincore();
    else if (!strcmp(cmd, "kcmp")) do_kcmp();
    else if (!strcmp(cmd, "pidfd")) do_pidfd();
    else if (!strcmp(cmd, "sigqueue")) do_sigqueue();
    else if (!strcmp(cmd, "tgsigqueue")) do_tgsigqueue();
    else if (!strcmp(cmd, "tkill")) do_tkill();
    else if (!strcmp(cmd, "tgkill")) do_tgkill();
    else if (!strcmp(cmd, "personality")) do_personality();
    else if (!strcmp(cmd, "prctl")) do_prctl();
    else if (!strcmp(cmd, "statx")) do_statx();
    else if (!strcmp(cmd, "all")) {
        do_statx(); do_prctl(); do_personality();
        do_tkill(); do_tgkill(); do_sigqueue(); do_tgsigqueue();
        do_mincore(); do_kcmp(); do_pidfd(); do_sendto(); do_ptrace();
    } else { fprintf(stderr, "unknown cmd %s\n", cmd); return 2; }
    return 0;
}
