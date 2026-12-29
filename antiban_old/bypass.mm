// ============================================================
//  bypass.mm — Free Fire anti-ban / anti-detección (iOS)
//  Tweak para Theos (rootful / rootless / Dopamine / palera1n)
//
//  Qué hace (lado cliente):
//    · Oculta archivos/carpetas de jailbreak (stat/access/fopen/opendir/readlink/realpath/NSFileManager)
//    · Oculta la propia dylib y libs tipo frida/substrate/ellekit en la lista de imágenes dyld
//    · Filtra variables de entorno DYLD_* (getenv / NSProcessInfo.environment)
//    · Parcha sysctl/sysctlbyname (P_TRACED) y ptrace(PT_DENY_ATTACH)
//    · Bloquea fork() (chequeo clásico de sandbox roto)
//    · Oculta URL schemes de jailbreak (cydia://, sileo://, zebra://...)
//    · (opcional, BLOCK_SELF_KILL=1) bloquea exit()/abort() si el anti-cheat intenta cerrar el juego
//
//  Compilar:
//    make package FINALPACKAGE=1
//    rootless: THEOS_PACKAGE_SCHEME=rootless make package FINALPACKAGE=1
//
//  Nota: esto tapa el lado cliente (detección local). El anti-cheat del
//  servidor (patrones de gameplay, telemetría, memoria) no se tapa desde acá.
// ============================================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/dyld_images.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <sys/sysctl.h>
#import <sys/proc.h>
#import <sys/ptrace.h>
#import <sys/types.h>
#import <unistd.h>
#import <dirent.h>
#import <string.h>
#import <strings.h>
#import <errno.h>
#import <stdlib.h>

// ------------------ CONFIG ------------------
#ifndef HIDE_JB_ARTIFACTS
#define HIDE_JB_ARTIFACTS 1
#endif
#ifndef HIDE_DYLD_IMAGES
#define HIDE_DYLD_IMAGES 1
#endif
#ifndef HIDE_ENV
#define HIDE_ENV 1
#endif
#ifndef BLOCK_SELF_KILL
#define BLOCK_SELF_KILL 0
#endif
// --------------------------------------------

// Rutas típicas de jailbreak (prefijo, case-insensitive)
static const char *kHiddenPrefixes[] = {
    "/Applications/Cydia.app",
    "/Applications/Sileo.app",
    "/Applications/Zebra.app",
    "/Applications/Installer.app",
    "/Applications/Filza.app",
    "/Library/MobileSubstrate",
    "/Library/dpkg",
    "/usr/lib/TweakInject",
    "/usr/lib/TweakLoader.dylib",
    "/usr/lib/libsubstitute.dylib",
    "/usr/lib/libhooker.dylib",
    "/usr/libexec/cydia",
    "/usr/sbin/sshd",
    "/usr/sbin/frida-server",
    "/usr/bin/ssh",
    "/usr/bin/scp",
    "/usr/bin/cycript",
    "/usr/share/cycript",
    "/usr/share/frida",
    "/usr/share/ellekit",
    "/bin/bash",
    "/etc/apt",
    "/etc/ssh",
    "/etc/dpkg",
    "/var/cache/apt",
    "/var/lib/dpkg",
    "/var/run/frida",
    "/private/var/lib/apt",
    "/private/var/lib/cydia",
    "/private/var/lib/dpkg",
    "/private/var/stash",
    "/private/var/tmp/cydia.log",
    "/.installed_unc0ver",
    "/.bootstrapped",
    "/.taurine",
    "/.procursus",
    NULL
};

// Subcadenas para nombres de imágenes dyld / símbolos
static const char *kHiddenImageSubstr[] = {
    "frida",
    "substrate",
    "substitute",
    "libhooker",
    "ellekit",
    "tweakinject",
    "cydia",
    "sileo",
    "cycript",
    "freefirebypass",
    NULL
};

static inline bool isHiddenPath(const char *p) {
#if HIDE_JB_ARTIFACTS
    if (!p) return false;
    if (strcasestr(p, "/var/jb") != NULL) return true; // rootless jailbreak root
    for (int i = 0; kHiddenPrefixes[i] != NULL; i++) {
        if (strncasecmp(p, kHiddenPrefixes[i], strlen(kHiddenPrefixes[i])) == 0) return true;
    }
    if (strcasestr(p, "FreeFireBypass") != NULL) return true;
#endif
    return false;
}

static inline bool isHiddenImageName(const char *name) {
    if (!name) return false;
    if (isHiddenPath(name)) return true;
#if HIDE_DYLD_IMAGES
    for (int i = 0; kHiddenImageSubstr[i] != NULL; i++) {
        if (strcasestr(name, kHiddenImageSubstr[i]) != NULL) return true;
    }
#endif
    return false;
}

// ------------------ Infra de hooking ------------------

typedef void (*MSHookFunction_t)(void *symbol, void *replace, void **result);
typedef void *(*dlsym_fn)(void *handle, const char *symbol);
typedef void *(*dlopen_fn)(const char *path, int mode);

static MSHookFunction_t g_MSHookFunction = NULL;
static dlsym_fn g_real_dlsym = NULL;
static dlopen_fn g_real_dlopen = NULL;

static inline void hookCSym(const char *name, void *replacement, void **orig) {
    if (!g_MSHookFunction || !g_real_dlsym) return;
    void *sym = g_real_dlsym(RTLD_DEFAULT, name);
    if (!sym) return;
    g_MSHookFunction(sym, replacement, orig);
}

static inline void hookInstance(Class cls, SEL sel, IMP repl, IMP *orig) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    IMP prev = method_setImplementation(m, repl);
    if (orig) *orig = prev;
}

// ------------------ Hooks Objective-C ------------------

static BOOL (*orig_fileExists1)(id, SEL, NSString *);
static BOOL h_fileExists1(id self, SEL _cmd, NSString *path) {
    if (isHiddenPath(path.UTF8String)) return NO;
    return orig_fileExists1(self, _cmd, path);
}

static BOOL (*orig_fileExists2)(id, SEL, NSString *, BOOL *);
static BOOL h_fileExists2(id self, SEL _cmd, NSString *path, BOOL *isDir) {
    if (isHiddenPath(path.UTF8String)) { if (isDir) *isDir = NO; return NO; }
    return orig_fileExists2(self, _cmd, path, isDir);
}

static BOOL (*orig_isReadable)(id, SEL, NSString *);
static BOOL h_isReadable(id self, SEL _cmd, NSString *path) {
    if (isHiddenPath(path.UTF8String)) return NO;
    return orig_isReadable(self, _cmd, path);
}

static BOOL (*orig_isExecutable)(id, SEL, NSString *);
static BOOL h_isExecutable(id self, SEL _cmd, NSString *path) {
    if (isHiddenPath(path.UTF8String)) return NO;
    return orig_isExecutable(self, _cmd, path);
}

static NSArray *(*orig_contentsOfDir)(id, SEL, NSString *, NSError **);
static NSArray *h_contentsOfDir(id self, SEL _cmd, NSString *path, NSError **error) {
    NSArray *res = orig_contentsOfDir(self, _cmd, path, error);
#if HIDE_JB_ARTIFACTS
    if (!res) return res;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:res.count];
    for (NSString *item in res) {
        if (!isHiddenPath(item.UTF8String)) [out addObject:item];
    }
    return out;
#else
    return res;
#endif
}

static NSDictionary *(*orig_environment)(id, SEL);
static NSDictionary *h_environment(id self, SEL _cmd) {
    NSDictionary *env = orig_environment(self, _cmd);
#if HIDE_ENV
    if (env) {
        NSMutableDictionary *filtered = [env mutableCopy];
        for (NSString *key in env) {
            if ([key hasPrefix:@"DYLD_"] || [key isEqualToString:@"JAILBREAK"] || [key isEqualToString:@"JB"]) {
                [filtered removeObjectForKey:key];
            }
        }
        return filtered;
    }
#endif
    return env;
}

static BOOL (*orig_checkReachable)(id, SEL, NSError **);
static BOOL h_checkReachable(id self, SEL _cmd, NSError **error) {
    NSURL *u = (NSURL *)self;
    if (isHiddenPath(u.path.UTF8String)) { if (error) *error = nil; return NO; }
    return orig_checkReachable(self, _cmd, error);
}

static bool isJailbreakScheme(NSURL *url) {
    if (!url) return false;
    NSString *s = url.scheme.lowercaseString;
    if (s) {
        static NSArray *bad = nil;
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            bad = @[@"cydia", @"sileo", @"zebra", @"zbra", @"installer", @"undecimus", @"filza"];
        });
        if ([bad containsObject:s]) return true;
    }
    if (isHiddenPath(url.absoluteString.UTF8String)) return true;
    return false;
}

static BOOL (*orig_canOpenURL)(id, SEL, NSURL *);
static BOOL h_canOpenURL(id self, SEL _cmd, NSURL *url) {
    if (isJailbreakScheme(url)) return NO;
    return orig_canOpenURL ? orig_canOpenURL(self, _cmd, url) : NO;
}

static BOOL (*orig_openURL)(id, SEL, NSURL *);
static BOOL h_openURL(id self, SEL _cmd, NSURL *url) {
    if (isJailbreakScheme(url)) return NO;
    return orig_openURL ? orig_openURL(self, _cmd, url) : NO;
}

static void (*orig_openURL_opts)(id, SEL, NSURL *, NSDictionary *, void (^)(BOOL));
static void h_openURL_opts(id self, SEL _cmd, NSURL *url, NSDictionary *options, void (^completion)(BOOL)) {
    if (isJailbreakScheme(url)) {
        if (completion) completion(NO);
        return;
    }
    if (orig_openURL_opts) orig_openURL_opts(self, _cmd, url, options, completion);
    else if (completion) completion(NO);
}

// ------------------ Hooks C (syscall/libc) ------------------

static int (*orig_stat)(const char *, struct stat *);
static int h_stat(const char *path, struct stat *buf) {
    if (isHiddenPath(path)) { errno = ENOENT; return -1; }
    return orig_stat(path, buf);
}

static int (*orig_lstat)(const char *, struct stat *);
static int h_lstat(const char *path, struct stat *buf) {
    if (isHiddenPath(path)) { errno = ENOENT; return -1; }
    return orig_lstat(path, buf);
}

static int (*orig_access)(const char *, int);
static int h_access(const char *path, int mode) {
    if (isHiddenPath(path)) { errno = ENOENT; return -1; }
    return orig_access(path, mode);
}

static FILE *(*orig_fopen)(const char *, const char *);
static FILE *h_fopen(const char *path, const char *mode) {
    if (isHiddenPath(path)) { errno = ENOENT; return NULL; }
    return orig_fopen(path, mode);
}

static DIR *(*orig_opendir)(const char *);
static DIR *h_opendir(const char *path) {
    if (isHiddenPath(path)) { errno = ENOENT; return NULL; }
    return orig_opendir(path);
}

static ssize_t (*orig_readlink)(const char *, char *, size_t);
static ssize_t h_readlink(const char *path, char *buf, size_t bufsiz) {
    if (isHiddenPath(path)) { errno = ENOENT; return -1; }
    return orig_readlink(path, buf, bufsiz);
}

static char *(*orig_realpath)(const char *, char *);
static char *h_realpath(const char *path, char *resolved) {
    if (isHiddenPath(path)) { errno = ENOENT; return NULL; }
    return orig_realpath(path, resolved);
}

static char *(*orig_getenv)(const char *);
static char *h_getenv(const char *name) {
#if HIDE_ENV
    if (name) {
        static const char *bad[] = {
            "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
            "DYLD_FORCE_FLAT_NAMESPACE", "DYLD_IMAGE_SUFFIX",
            "JAILBREAK", "JB", NULL
        };
        for (int i = 0; bad[i] != NULL; i++) {
            if (strcmp(name, bad[i]) == 0) return NULL;
        }
    }
#endif
    return orig_getenv(name);
}

static int (*orig_ptrace)(int, pid_t, caddr_t, int);
static int h_ptrace(int request, pid_t pid, caddr_t addr, int data) {
    if (request == PT_DENY_ATTACH) return 0;
    return orig_ptrace(request, pid, addr, data);
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int h_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r == 0 && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc) &&
        name && namelen >= 2 && name[0] == CTL_KERN && name[1] == KERN_PROC) {
        struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
        kp->kp_proc.p_flag &= ~P_TRACED;
    }
    return r;
}

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int h_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (r == 0 && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc) &&
        name && strncmp(name, "kern.proc", 9) == 0) {
        struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
        kp->kp_proc.p_flag &= ~P_TRACED;
    }
    return r;
}

static pid_t (*orig_fork)(void);
static pid_t h_fork(void) {
    errno = EPERM;
    return -1;
}

static void (*orig_exit)(int);
static void h_exit(int status) {
#if BLOCK_SELF_KILL
    for (;;) pause();
#else
    orig_exit(status);
#endif
}

static void (*orig_abort)(void);
static void h_abort(void) {
#if BLOCK_SELF_KILL
    for (;;) pause();
#else
    orig_abort();
#endif
}

static void *(*orig_dlopen)(const char *, int);
static void *h_dlopen(const char *path, int mode) {
    if (isHiddenImageName(path)) return NULL;
    return orig_dlopen(path, mode);
}

static void *(*orig_dlsym)(void *, const char *);
static void *h_dlsym(void *handle, const char *symbol) {
    if (isHiddenImageName(symbol)) return NULL;
    return orig_dlsym(handle, symbol);
}

static const char *(*orig_dyld_get_image_name)(uint32_t);
static const char *h_dyld_get_image_name(uint32_t index) {
    const char *name = orig_dyld_get_image_name(index);
#if HIDE_DYLD_IMAGES
    if (name && isHiddenImageName(name)) return "/usr/lib/libobjc.A.dylib";
#endif
    return name;
}

static int (*orig_dladdr)(const void *, Dl_info *);
static int h_dladdr(const void *addr, Dl_info *info) {
    int r = orig_dladdr(addr, info);
#if HIDE_DYLD_IMAGES
    if (r && info && info->dli_fname && isHiddenImageName(info->dli_fname))
        info->dli_fname = "/usr/lib/libobjc.A.dylib";
#endif
    return r;
}

// ------------------ Init ------------------

__attribute__((constructor))
static void ffbypass_init(void) {
    g_real_dlsym = (dlsym_fn)dlsym(RTLD_DEFAULT, "dlsym");
    g_real_dlopen = (dlopen_fn)dlsym(RTLD_DEFAULT, "dlopen");
    g_MSHookFunction = (MSHookFunction_t)dlsym(RTLD_DEFAULT, "MSHookFunction");

    if (!g_MSHookFunction) {
        const char *libs[] = {
            "/usr/lib/libsubstrate.dylib",
            "/usr/lib/libsubstitute.dylib",
            "/usr/lib/libhooker.dylib",
            NULL
        };
        for (int i = 0; libs[i] != NULL; i++) {
            void *h = g_real_dlopen ? g_real_dlopen(libs[i], RTLD_NOW) : dlopen(libs[i], RTLD_NOW);
            if (h && g_real_dlsym) {
                g_MSHookFunction = (MSHookFunction_t)g_real_dlsym(h, "MSHookFunction");
                if (g_MSHookFunction) break;
            }
        }
    }

    // --- Objective-C ---
    Class fm = objc_getClass("NSFileManager");
    if (fm) {
        hookInstance(fm, @selector(fileExistsAtPath:), (IMP)h_fileExists1, (IMP *)&orig_fileExists1);
        hookInstance(fm, @selector(fileExistsAtPath:isDirectory:), (IMP)h_fileExists2, (IMP *)&orig_fileExists2);
        hookInstance(fm, @selector(isReadableFileAtPath:), (IMP)h_isReadable, (IMP *)&orig_isReadable);
        hookInstance(fm, @selector(isExecutableFileAtPath:), (IMP)h_isExecutable, (IMP *)&orig_isExecutable);
        hookInstance(fm, @selector(contentsOfDirectoryAtPath:error:), (IMP)h_contentsOfDir, (IMP *)&orig_contentsOfDir);
    }

    Class urlCls = objc_getClass("NSURL");
    if (urlCls) {
        hookInstance(urlCls, @selector(checkResourceIsReachableAndReturnError:), (IMP)h_checkReachable, (IMP *)&orig_checkReachable);
    }

    Class appCls = objc_getClass("UIApplication");
    if (appCls) {
        hookInstance(appCls, @selector(canOpenURL:), (IMP)h_canOpenURL, (IMP *)&orig_canOpenURL);
        hookInstance(appCls, @selector(openURL:), (IMP)h_openURL, (IMP *)&orig_openURL);
        hookInstance(appCls, @selector(openURL:options:completionHandler:), (IMP)h_openURL_opts, (IMP *)&orig_openURL_opts);
    }

    Class pi = objc_getClass("NSProcessInfo");
    if (pi) {
        hookInstance(pi, @selector(environment), (IMP)h_environment, (IMP *)&orig_environment);
    }

    // --- C / syscall ---
    hookCSym("stat", (void *)h_stat, (void **)&orig_stat);
    hookCSym("lstat", (void *)h_lstat, (void **)&orig_lstat);
    hookCSym("access", (void *)h_access, (void **)&orig_access);
    hookCSym("fopen", (void *)h_fopen, (void **)&orig_fopen);
    hookCSym("opendir", (void *)h_opendir, (void **)&orig_opendir);
    hookCSym("readlink", (void *)h_readlink, (void **)&orig_readlink);
    hookCSym("realpath", (void *)h_realpath, (void **)&orig_realpath);
    hookCSym("getenv", (void *)h_getenv, (void **)&orig_getenv);
    hookCSym("ptrace", (void *)h_ptrace, (void **)&orig_ptrace);
    hookCSym("sysctl", (void *)h_sysctl, (void **)&orig_sysctl);
    hookCSym("sysctlbyname", (void *)h_sysctlbyname, (void **)&orig_sysctlbyname);
    hookCSym("fork", (void *)h_fork, (void **)&orig_fork);
    hookCSym("exit", (void *)h_exit, (void **)&orig_exit);
    hookCSym("abort", (void *)h_abort, (void **)&orig_abort);
    hookCSym("dlopen", (void *)h_dlopen, (void **)&orig_dlopen);
    hookCSym("_dyld_get_image_name", (void *)h_dyld_get_image_name, (void **)&orig_dyld_get_image_name);
    hookCSym("dladdr", (void *)h_dladdr, (void **)&orig_dladdr);
    hookCSym("dlsym", (void *)h_dlsym, (void **)&orig_dlsym);
}
