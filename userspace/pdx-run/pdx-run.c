// NM-MEGA-ALL5 验收执行器：轮询 /private/var/tmp/pdxrun.req（27027: "VPU RUN @..."），只做白名单动作，输出到 pdxrun.log。
//   get <name>          读白名单 sysctl（≤8 B 按整数，另附十六进制字）
//   set <name> <int>    仅 kern.pdx_wifi_l1、kern.pdx_jetsam_min_mb
//   clock <n>           每秒采一次 4 个 monotonic 节点
//   gnss [start] <sec>  /usr/libexec/pdx-gnssd --device /dev/pdxgnss [--start] --seconds N
//   gnsskill <sec>      带 --start 启动，sec 秒后 SIGKILL（验证内核 autostop）
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define REQ "/private/var/tmp/pdxrun.req"
#define LOGF "/private/var/tmp/pdxrun.log"
static const char *const readable[] = {
    "vm.compressor.mode", "vm.compressor_mode", "vm.compressor_is_active", "vm.freeze_enabled", "vm.swap_enabled",
    "vm.swapusage", "kern.monotonicclock", "kern.monotonicclock_usecs", "kern.monotonicclock_rate_usecs",
    "kern.monotoniclock_offset_usecs", "kern.pdx_jetsam_min_mb", "kern.pdx_wifi_l1", "kern.pdx_wifi_l1_state",
    "kern.pdx_wifi_rddm", "kern.pdx_see", "kern.osversion", "kern.memorystatus_level",
};
static const char *const writable[] = {"kern.pdx_wifi_l1", "kern.pdx_jetsam_min_mb"};
static FILE *out;

static int listed(const char *const *list, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++) if (!strcmp(list[i], name)) return 1;
    return 0;
}
static void get(const char *name) {
    uint32_t w[64];
    size_t len = sizeof(w);
    memset(w, 0, sizeof(w));
    if (!listed(readable, sizeof(readable) / sizeof(*readable), name)) { fprintf(out, "%s: denied\n", name); return; }
    if (sysctlbyname(name, w, &len, NULL, 0)) { fprintf(out, "%s: errno %d\n", name, errno); return; }
    fprintf(out, "%s: len=%zu", name, len);
    if (len == 4) fprintf(out, " int=%d", (int)w[0]);
    if (len == 8 || len == 16) for (size_t i = 0; i < len / 4; i += 2) fprintf(out, " q=%lld", (long long)((uint64_t)w[i + 1] << 32 | w[i]));
    fprintf(out, " hex=");
    for (size_t i = 0; i < (len + 3) / 4 && i < 64; i++) fprintf(out, "%08x ", w[i]);
    fprintf(out, "\n");
}
static void set(const char *name, int value) {
    if (!listed(writable, 2, name)) { fprintf(out, "%s: denied\n", name); return; }
    int rc = sysctlbyname(name, NULL, NULL, &value, sizeof(value));
    fprintf(out, "set %s=%d rc=%d errno=%d\n", name, value, rc, rc ? errno : 0);
    get(name);
}
static void clocks(int n) {
    for (int i = 0; i < n; i++) {
        uint32_t s = 0; uint64_t u = 0, pair[2] = {0, 0}, r = 0; int64_t off = 0;
        size_t a = 4, b = 8, c = 16, d = 8, e = 8;
        int x1 = sysctlbyname("kern.monotonicclock", &s, &a, NULL, 0), x2 = sysctlbyname("kern.monotonicclock_usecs", &u, &b, NULL, 0),
            x3 = sysctlbyname("kern.monotonicclock_usecs", pair, &c, NULL, 0), x4 = sysctlbyname("kern.monotonicclock_rate_usecs", &r, &d, NULL, 0),
            x5 = sysctlbyname("kern.monotoniclock_offset_usecs", &off, &e, NULL, 0);
        struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
        fprintf(out, "clk rc=%d%d%d%d%d len=%zu/%zu/%zu/%zu/%zu s=%u us=%llu pair=%llu,%llu rate=%llu off_nonzero=%d ref_us=%llu\n", x1, x2, x3, x4, x5,
                a, b, c, d, e, s, (unsigned long long)u, (unsigned long long)pair[0], (unsigned long long)pair[1], (unsigned long long)r, off != 0,
                (unsigned long long)t.tv_sec * 1000000ULL + (unsigned long long)t.tv_nsec / 1000ULL);
        if (i + 1 < n) sleep(1);
    }
}
static void gnss(int start, int seconds, int killat) {
    char sec[16];
    snprintf(sec, sizeof(sec), "%d", seconds);
    char *argv[8]; int n = 0;
    argv[n++] = "pdx-gnssd"; argv[n++] = "--device"; argv[n++] = "/dev/pdxgnss";
    if (start) argv[n++] = "--start";
    argv[n++] = "--seconds"; argv[n++] = sec; argv[n] = NULL;
    char *env[] = {NULL};
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    fflush(out);
    posix_spawn_file_actions_adddup2(&fa, fileno(out), 1);
    posix_spawn_file_actions_adddup2(&fa, fileno(out), 2);
    pid_t pid = 0; int st = 0;
    int rc = posix_spawn(&pid, "/usr/libexec/pdx-gnssd", &fa, NULL, argv, env);
    posix_spawn_file_actions_destroy(&fa);
    fprintf(out, "spawn rc=%d start=%d seconds=%d kill=%d\n", rc, start, seconds, killat); fflush(out);
    if (rc) return;
    int limit = killat ? killat : seconds + 20, i = 0;
    while (i < limit * 10) { pid_t w = waitpid(pid, &st, WNOHANG); if (w == pid) goto done; usleep(100000); i++; }
    kill(pid, SIGKILL);
    fprintf(out, "killed at %d s\n", limit);
    waitpid(pid, &st, 0);
done:
    fseek(out, 0, SEEK_END);
    fprintf(out, "exit=%d sig=%d after %.1f s\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1, WIFSIGNALED(st) ? WTERMSIG(st) : 0, i / 10.0);
}
static int clampi(const char *s, int lo, int hi) { int v = s ? atoi(s) : lo; return v < lo ? lo : v > hi ? hi : v; }
static void run(char *line) {
    fprintf(out, "#req %s\n", line);
    char *save = NULL, *cmd = strtok_r(line, " \r\n", &save), *a = strtok_r(NULL, " \r\n", &save), *b = strtok_r(NULL, " \r\n", &save);
    if (!cmd) return;
    if (!strcmp(cmd, "get")) for (; a; a = b, b = strtok_r(NULL, " \r\n", &save)) get(a);
    else if (!strcmp(cmd, "set") && a && b) set(a, atoi(b));
    else if (!strcmp(cmd, "clock")) clocks(clampi(a, 1, 60));
    else if (!strcmp(cmd, "gnss")) { int st = a && !strcmp(a, "start"); gnss(st, clampi(st ? b : a, 5, 120), 0); }
    else if (!strcmp(cmd, "gnsskill")) gnss(1, 60, clampi(a, 3, 50));
    else fprintf(out, "unknown\n");
}
int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--serve")) return 2;
    signal(SIGPIPE, SIG_IGN);
    unlink(REQ);
    for (;;) {
        int fd = open(REQ, O_RDONLY);
        if (fd < 0) { sleep(1); continue; }
        char line[200]; ssize_t n = read(fd, line, sizeof(line) - 1);
        close(fd); unlink(REQ);
        if (n <= 0) continue;
        line[n] = 0;
        out = fopen(LOGF, "w");
        if (!out) continue;
        run(line);
        fprintf(out, "#end\n");
        fclose(out);
    }
}
