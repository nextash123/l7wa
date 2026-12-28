// NEXTASH — hardened soft stealth (client probes only)
#include <stdarg.h>
// No send/recv/exit hooks. Server ban / blacklist still possible.
#include "fishhook/fishhook.h"
#include <dlfcn.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <fcntl.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <pthread.h>

#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif
#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif

typedef char *caddr_t;
extern "C" int ptrace(int, pid_t, caddr_t, int);

#pragma mark - path helpers

static int path_blocked(const char *path) {
    if (!path) return 0;
    static const char *k[] = {
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/Applications/Installer.app",
        "/var/jb",
        "/var/LIB",
        "/var/lib/apt",
        "/var/lib/cydia",
        "/Library/MobileSubstrate",
        "/usr/lib/TweakInject",
        "/usr/lib/libsubstrate",
        "/usr/lib/libhooker",
        "/usr/lib/substitute",
        "/usr/lib/ellekit",
        "/bin/bash",
        "/bin/sh",
        "/usr/sbin/sshd",
        "/usr/bin/ssh",
        "/etc/apt",
        "/.bootstrapped",
        "/private/var/lib/cydia",
        "frida",
        "cydia",
        "substrate",
        "ellekit",
        "substitute",
        "TweakInject",
        "MobileSubstrate",
        "libcycript",
        "SSLKillSwitch",
        NULL
    };
    for (int i = 0; k[i]; i++) {
        if (strstr(path, k[i])) return 1;
    }
    return 0;
}

static void scrub_image_path(const char *needle) {
    if (!needle || !*needle) return;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *img = _dyld_get_image_name(i);
        if (img && strstr(img, needle)) {
            size_t len = strlen(img);
            if (len) memset((void *)img, 0, len);
        }
    }
}

static void scrub_tweak_names(void) {
    const char *names[] = {
        "NEXTASH", "FFPanel5656", "monite", "Monite", "MobileSubstrate",
        "libsubstrate", "TweakInject", "ellekit", "substitute", "cycript",
        "frida", "SSLKillSwitch", NULL
    };
    for (int i = 0; names[i]; i++) scrub_image_path(names[i]);
}

#pragma mark - access / stat / lstat / open

static int (*orig_access)(const char *, int) = NULL;
static int fake_access(const char *path, int mode) {
    if (path_blocked(path)) { errno = ENOENT; return -1; }
    return orig_access ? orig_access(path, mode) : access(path, mode);
}

static int (*orig_stat)(const char *, struct stat *) = NULL;
static int fake_stat(const char *path, struct stat *buf) {
    if (path_blocked(path)) { errno = ENOENT; return -1; }
    return orig_stat ? orig_stat(path, buf) : stat(path, buf);
}

static int (*orig_lstat)(const char *, struct stat *) = NULL;
static int fake_lstat(const char *path, struct stat *buf) {
    if (path_blocked(path)) { errno = ENOENT; return -1; }
    return orig_lstat ? orig_lstat(path, buf) : lstat(path, buf);
}

static int (*orig_open)(const char *, int, ...) = NULL;
static int fake_open(const char *path, int flags, ...) {
    if (path_blocked(path)) { errno = ENOENT; return -1; }
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return orig_open ? orig_open(path, flags, mode) : open(path, flags, mode);
    }
    return orig_open ? orig_open(path, flags) : open(path, flags);
}

#pragma mark - ptrace

static int (*orig_ptrace)(int, pid_t, caddr_t, int) = NULL;
static int fake_ptrace(int request, pid_t pid, caddr_t addr, int data) {
    if (request == PT_DENY_ATTACH) return 0;
    return orig_ptrace ? orig_ptrace(request, pid, addr, data) : 0;
}

#pragma mark - sysctl: clear P_TRACED on self

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int fake_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                       void *newp, size_t newlen) {
    int ret = orig_sysctl
        ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen)
        : sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (ret == 0 && name && namelen >= 4 && oldp && oldlenp && *oldlenp >= 16) {
        // KERN_PROC + KERN_PROC_PID — best-effort clear P_TRACED in kinfo_proc
        if (name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID) {
            // kp_proc.p_flag sits early in kinfo_proc; scan first 64 ints for P_TRACED bit
            int *words = (int *)oldp;
            size_t count = (*oldlenp / sizeof(int));
            if (count > 64) count = 64;
            for (size_t i = 0; i < count; i++) {
                if (words[i] & P_TRACED)
                    words[i] &= ~P_TRACED;
            }
        }
    }
    return ret;
}

#pragma mark - getenv

static char *(*orig_getenv)(const char *) = NULL;
static char *fake_getenv(const char *name) {
    if (name && (
        !strcmp(name, "DYLD_INSERT_LIBRARIES") ||
        !strcmp(name, "DYLD_FORCE_FLAT_NAMESPACE") ||
        !strcmp(name, "DYLD_SHARED_REGION") ||
        !strcmp(name, "_MSSafeMode") ||
        !strcmp(name, "DYLD_PRINT_TO_FILE")))
        return NULL;
    return orig_getenv ? orig_getenv(name) : getenv(name);
}

#pragma mark - dladdr: hide our dylib path from casual scans

static int (*orig_dladdr)(const void *, Dl_info *) = NULL;
static int fake_dladdr(const void *addr, Dl_info *info) {
    int r = orig_dladdr ? orig_dladdr(addr, info) : dladdr(addr, info);
    if (r && info && info->dli_fname) {
        if (strstr(info->dli_fname, "NEXTASH") ||
            strstr(info->dli_fname, "FFPanel") ||
            strstr(info->dli_fname, "monite") ||
            strstr(info->dli_fname, "TweakInject") ||
            strstr(info->dli_fname, "MobileSubstrate")) {
            info->dli_fname = "/usr/lib/system/libsystem_c.dylib";
            info->dli_sname = NULL;
            info->dli_saddr = NULL;
        }
    }
    return r;
}

#pragma mark - SSL soft

typedef struct ssl_st SSL;
static long (*orig_SSL_get_verify_result)(SSL *) = NULL;
static long fake_SSL_get_verify_result(SSL *ssl) {
    if (orig_SSL_get_verify_result) (void)orig_SSL_get_verify_result(ssl);
    return 0;
}

#pragma mark - Soft clamps

extern "C" float SoftClampRecoil(float scale) {
    if (scale < 0.35f) scale = 0.35f;
    if (scale > 0.80f) scale = 0.80f;
    return scale * (0.94f + (float)(rand() % 120) / 1000.f);
}
extern "C" float SoftClampSpeed(float v) {
    if (v > 1.15f) return 1.15f;
    if (v < 1.0f) return 1.0f;
    return v;
}
extern "C" float SoftClampAimFov(float fov) {
    if (fov > 75.f) return 75.f;
    if (fov < 18.f) return 18.f;
    return fov;
}
extern "C" float SoftClampAimSmooth(float s) {
    if (s < 4.0f) return 4.0f;
    if (s > 14.f) return 14.f;
    return s;
}

#pragma mark - early ptrace deny on self

static void deny_attach_once(void) {
    // classic anti-debug self-call; fake_ptrace will swallow if rebound later
    ptrace(PT_DENY_ATTACH, 0, 0, 0);
}

#pragma mark - init

__attribute__((constructor(101)))
static void init_soft_bypass_hard(void) {
    srand((unsigned)time(NULL) ^ (unsigned)getpid() ^ (unsigned)mach_absolute_time());
    // staggered delay 100–280ms
    usleep((useconds_t)(100000 + (rand() % 180000)));

    scrub_tweak_names();
    deny_attach_once();

    struct rebinding rebs[] = {
        {"access", (void *)fake_access, (void **)&orig_access},
        {"stat",   (void *)fake_stat,   (void **)&orig_stat},
        {"lstat",  (void *)fake_lstat,  (void **)&orig_lstat},
        {"open",   (void *)fake_open,   (void **)&orig_open},
        {"ptrace", (void *)fake_ptrace, (void **)&orig_ptrace},
        {"sysctl", (void *)fake_sysctl, (void **)&orig_sysctl},
        {"getenv", (void *)fake_getenv, (void **)&orig_getenv},
        {"dladdr", (void *)fake_dladdr, (void **)&orig_dladdr},
        {"SSL_get_verify_result", (void *)fake_SSL_get_verify_result, (void **)&orig_SSL_get_verify_result},
    };
    rebind_symbols(rebs, sizeof(rebs) / sizeof(rebs[0]));

    // second scrub after images settle
    scrub_tweak_names();
}
