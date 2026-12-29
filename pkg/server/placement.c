/* Each long-lived PoolTasks worker borrows its carrier for the duration
 * of the loop. Never widen the inherited set when assigning a CPU. */
#define _GNU_SOURCE
#include <stdint.h>
#ifdef __linux__
#include <errno.h>
#include <malloc.h>
#include <sched.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* One small number from sysfs, or -1 when the kernel does not say. */
static int32_t cpu_file(uint32_t cpu, const char *name) {
    char path[96];
    int value;
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/%s", (unsigned)cpu, name);
    FILE *file = fopen(path, "re");
    if (!file) return -1;
    if (fscanf(file, "%d", &value) != 1) value = -1;
    fclose(file);
    return value;
}

/* The first number identifies the whole sibling set, even when the
 * process can only use a later sibling. It is never a pinning target. */
int32_t bloodmta_siblings(uint32_t cpu) { return cpu_file(cpu, "topology/thread_siblings_list"); }
int32_t bloodmta_capacity(uint32_t cpu) { return cpu_file(cpu, "cpu_capacity"); }
int32_t bloodmta_cluster(uint32_t cpu) { return cpu_file(cpu, "topology/cluster_id"); }

/* Every instance would choose the same CPUs, so only one at a time may
 * choose. An abstract socket name disappears with its process, also after
 * a crash. It is scoped to the network namespace, so containers with their
 * own network do not see each other. Only a taken name says no. */
int32_t bloodmta_claim(void) {
    static atomic_int state; /* 0 unknown, 1 ours, 2 taken */
    int known = atomic_load(&state);
    if (known) return known == 1;
    static const char name[] = "bloodmta-placement";
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    memcpy(address.sun_path + 1, name, sizeof(name) - 1);
    socklen_t size = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + sizeof(name));
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int taken = fd >= 0 && bind(fd, (struct sockaddr *)&address, size) && errno == EADDRINUSE;
    int unset = 0;
    if (!atomic_compare_exchange_strong(&state, &unset, taken ? 2 : 1)) {
        /* Another thread of this process answered first. */
        if (fd >= 0) close(fd);
        return unset == 1;
    }
    if (taken) close(fd);
    return !taken;
}

/* Width can be overridden or rounded up. Only spend a core when the
 * unified hierarchy reports no CPU quota, including on parent slices.
 * Unknown layouts (including legacy controllers) keep ordinary workers. */
int32_t bloodmta_unlimited(void) {
    char group[4096], path[4160], limit[16];
    FILE *file = fopen("/proc/self/cgroup", "re");
    if (!file) return 0;
    int ok = fgets(group, sizeof(group), file) && !strncmp(group, "0::/", 4)
        && strchr(group, '\n') && !strstr(group, "/..");
    fclose(file);
    if (!ok) return 0;
    group[strcspn(group, "\n")] = 0;
    char *dir = group + 3;
    if (!dir[1]) *dir = 0;
    for (;;) {
        snprintf(path, sizeof(path), "/sys/fs/cgroup%s/cpu.max", dir);
        file = fopen(path, "re");
        /* The system root has no parent to enforce a limit. */
        if (!file) return !*dir && errno == ENOENT && !access("/sys/fs/cgroup/cgroup.controllers", R_OK);
        ok = fscanf(file, "%15s", limit) == 1 && !strcmp(limit, "max");
        fclose(file);
        if (!ok || !*dir) return ok;
        *strrchr(dir, '/') = 0;
    }
}

static _Thread_local cpu_set_t previous;
static _Thread_local int bound;

int32_t bloodmta_allowed(uint32_t cpu) {
    cpu_set_t mask;
    return cpu < CPU_SETSIZE && !sched_getaffinity(0, sizeof(mask), &mask)
        && CPU_ISSET(cpu, &mask);
}

int32_t bloodmta_pin(uint32_t cpu) {
    cpu_set_t mask;
    if (bound || cpu >= CPU_SETSIZE || sched_getaffinity(0, sizeof(previous), &previous)
            || !CPU_ISSET(cpu, &previous)) return 0;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    if (sched_setaffinity(0, sizeof(mask), &mask)) return 0;
    bound = 1;
    return 1;
}

int32_t bloodmta_unpin(void) {
    if (!bound || sched_setaffinity(0, sizeof(previous), &previous)) return 0;
    bound = 0;
    return 1;
}

/* On hybrid CPUs where the fastest physical cores form a majority (>= 3), fill
 * `out` (if non-NULL) with all allowed logical CPUs at the top capacity and
 * return the fast physical core count. Otherwise return 0. */
static int32_t fast_cpu_set(const cpu_set_t *allowed, cpu_set_t *out) {
    int32_t capacity[CPU_SETSIZE] = {0};
    int32_t fastest = 0, fast = 0, total = 0;
    for (uint32_t cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, allowed)) continue;
        int32_t cap = bloodmta_capacity(cpu);
        int32_t group = bloodmta_siblings(cpu);
        if (cap <= 0 || group < 0 || group >= CPU_SETSIZE) return 0;
        if (capacity[group] && capacity[group] != cap) return 0;
        if (cap > fastest) {
            fastest = cap;
            fast = 0;
            if (out) CPU_ZERO(out);
        }
        /* Count a physical core only once, but allow every permitted sibling. */
        if (cap == fastest && out) CPU_SET(cpu, out);
        if (!capacity[group]) {
            capacity[group] = cap;
            ++total;
            if (cap == fastest) ++fast;
        }
    }
    return fast >= 3 && fast < total && fast > total - fast ? fast : 0;
}

int32_t bloodmta_fast_cores(void) {
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed)) return 0;
    return fast_cpu_set(&allowed, NULL);
}

int32_t bloodmta_pin_fast(void) {
    cpu_set_t mask;
    if (bound || sched_getaffinity(0, sizeof(previous), &previous)) return 0;
    if (fast_cpu_set(&previous, &mask) == 0) return 0;
    if (sched_setaffinity(0, sizeof(mask), &mask)) return 0;
    bound = 1;
    return 1;
}

uint64_t bloodmta_heap_bytes(void) {
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
    struct mallinfo2 mi = mallinfo2();
    return (uint64_t)mi.uordblks;
#else
    return 0;
#endif
}

int32_t bloodmta_malloc_trim(void) {
#if defined(__GLIBC__)
    return malloc_trim(0);
#else
    return 0;
#endif
}
#else
int32_t bloodmta_unlimited(void) { return 0; }
int32_t bloodmta_claim(void) { return 0; }
int32_t bloodmta_siblings(uint32_t cpu) { (void)cpu; return -1; }
int32_t bloodmta_capacity(uint32_t cpu) { (void)cpu; return -1; }
int32_t bloodmta_cluster(uint32_t cpu) { (void)cpu; return -1; }
int32_t bloodmta_allowed(uint32_t cpu) { (void)cpu; return 0; }
int32_t bloodmta_pin(uint32_t cpu) { (void)cpu; return 0; }
int32_t bloodmta_unpin(void) { return 0; }
int32_t bloodmta_fast_cores(void) { return 0; }
int32_t bloodmta_pin_fast(void) { return 0; }
uint64_t bloodmta_heap_bytes(void) { return 0; }
int32_t bloodmta_malloc_trim(void) { return 0; }
#endif

#include <stdatomic.h>
#if defined(__aarch64__) && !defined(__clang__) && defined(__ARM_ACLE)
#include <arm_acle.h>
#endif

void bloodmta_relax(void) {
    for (unsigned i = 0; i < 256; ++i) {
#if defined(__aarch64__) && defined(__clang__)
        __builtin_arm_yield();
#elif defined(__aarch64__) && defined(__ARM_ACLE)
        __yield();
#elif defined(__x86_64__) || defined(__i386__)
        __builtin_ia32_pause();
#else
        atomic_signal_fence(memory_order_seq_cst);
#endif
    }
}
