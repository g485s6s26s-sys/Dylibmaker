/*
 * StealthGuard — Stealth Core (masquerade mode) for ACE / CoD Mobile 1.0.59
 * Pure C. clang -x c. arm64e, iOS 26.2.1, non-jailbroken.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <dlfcn.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <sys/ptrace.h>
#include <uuid/uuid.h>
#include <mach/mach.h>
#include <mach/task_info.h>
#include <mach-o/loader.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>

#include "fishhook.h"

#if __has_include(<sys/codesign.h>)
#  include <sys/codesign.h>
#endif
#ifndef CS_OPS_STATUS
#  define CS_OPS_STATUS 0
#endif
#ifndef CS_DEBUGGED
#  define CS_DEBUGGED 0x10000000u
#endif
#ifndef PT_DENY_ATTACH
#  define PT_DENY_ATTACH 31
#endif

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

/* ===================== 1) السلاسل المشفّرة ===================== */
#define SGX(c) ((char)((uint8_t)(c) ^ 0x5D))

static const char K_KRAEZ[] = { SGX('K'),SGX('r'),SGX('A'),SGX('e'),SGX('z'),SGX('.'),SGX('d'),
                                SGX('y'),SGX('l'),SGX('i'),SGX('b'),0 };
static const char K_SELF [] = { SGX('S'),SGX('t'),SGX('e'),SGX('a'),SGX('l'),SGX('t'),SGX('h'),
                                SGX('G'),SGX('u'),SGX('a'),SGX('r'),SGX('d'),SGX('.'),SGX('d'),
                                SGX('y'),SGX('l'),SGX('i'),SGX('b'),0 };

static const char K_PRE[] = { SGX('/'),SGX('S'),SGX('y'),SGX('s'),SGX('t'),SGX('e'),SGX('m'),
                              SGX('/'),SGX('L'),SGX('i'),SGX('b'),SGX('r'),SGX('a'),SGX('r'),
                              SGX('y'),SGX('/'),SGX('P'),SGX('r'),SGX('i'),SGX('v'),SGX('a'),
                              SGX('t'),SGX('e'),SGX('F'),SGX('r'),SGX('a'),SGX('m'),SGX('e'),
                              SGX('w'),SGX('o'),SGX('r'),SGX('k'),SGX('s'),SGX('/'),0 };
static const char K_FW1[] = { SGX('A'),SGX('p'),SGX('p'),SGX('S'),SGX('u'),SGX('p'),SGX('p'),
                              SGX('o'),SGX('r'),SGX('t'),SGX('U'),SGX('I'),0 };
static const char K_FW2[] = { SGX('D'),SGX('a'),SGX('t'),SGX('a'),SGX('M'),SGX('i'),SGX('g'),
                              SGX('r'),SGX('a'),SGX('t'),SGX('i'),SGX('o'),SGX('n'),0 };
static const char K_FW3[] = { SGX('M'),SGX('o'),SGX('b'),SGX('i'),SGX('l'),SGX('e'),SGX('A'),
                              SGX('c'),SGX('t'),SGX('i'),SGX('v'),SGX('a'),SGX('t'),SGX('i'),
                              SGX('o'),SGX('n'),0 };

static const char K_N01[] = { SGX('_'),SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('i'),
                              SGX('m'),SGX('a'),SGX('g'),SGX('e'),SGX('_'),SGX('c'),SGX('o'),
                              SGX('u'),SGX('n'),SGX('t'),0 };
static const char K_N02[] = { SGX('_'),SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('g'),
                              SGX('e'),SGX('t'),SGX('_'),SGX('i'),SGX('m'),SGX('a'),SGX('g'),
                              SGX('e'),SGX('_'),SGX('n'),SGX('a'),SGX('m'),SGX('e'),0 };
static const char K_N03[] = { SGX('_'),SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('g'),
                              SGX('e'),SGX('t'),SGX('_'),SGX('i'),SGX('m'),SGX('a'),SGX('g'),
                              SGX('e'),SGX('_'),SGX('h'),SGX('e'),SGX('a'),SGX('d'),SGX('e'),
                              SGX('r'),0 };
static const char K_N04[] = { SGX('_'),SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('g'),
                              SGX('e'),SGX('t'),SGX('_'),SGX('i'),SGX('m'),SGX('a'),SGX('g'),
                              SGX('e'),SGX('_'),SGX('v'),SGX('m'),SGX('a'),SGX('d'),SGX('d'),
                              SGX('r'),SGX('_'),SGX('s'),SGX('l'),SGX('i'),SGX('d'),SGX('e'),0 };
static const char K_N05[] = { SGX('_'),SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('g'),
                              SGX('e'),SGX('t'),SGX('_'),SGX('a'),SGX('l'),SGX('l'),SGX('_'),
                              SGX('i'),SGX('m'),SGX('a'),SGX('g'),SGX('e'),SGX('_'),SGX('i'),
                              SGX('n'),SGX('f'),SGX('o'),SGX('s'),0 };
static const char K_N06[] = { SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('i'),SGX('m'),
                              SGX('a'),SGX('g'),SGX('e'),SGX('_'),SGX('c'),SGX('o'),SGX('u'),
                              SGX('n'),SGX('t'),0 };
static const char K_N07[] = { SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('g'),SGX('e'),
                              SGX('t'),SGX('_'),SGX('i'),SGX('m'),SGX('a'),SGX('g'),SGX('e'),
                              SGX('_'),SGX('n'),SGX('a'),SGX('m'),SGX('e'),0 };
static const char K_N08[] = { SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('g'),SGX('e'),
                              SGX('t'),SGX('_'),SGX('i'),SGX('m'),SGX('a'),SGX('g'),SGX('e'),
                              SGX('_'),SGX('h'),SGX('e'),SGX('a'),SGX('d'),SGX('e'),SGX('r'),0 };
static const char K_N09[] = { SGX('d'),SGX('y'),SGX('l'),SGX('d'),SGX('_'),SGX('g'),SGX('e'),
                              SGX('t'),SGX('_'),SGX('i'),SGX('m'),SGX('a'),SGX('g'),SGX('e'),
                              SGX('_'),SGX('v'),SGX('m'),SGX('a'),SGX('d'),SGX('d'),SGX('r'),
                              SGX('_'),SGX('s'),SGX('l'),SGX('i'),SGX('d'),SGX('e'),0 };
static const char K_N10[] = { SGX('d'),SGX('l'),SGX('a'),SGX('d'),SGX('d'),SGX('r'),0 };
static const char K_N11[] = { SGX('d'),SGX('l'),SGX('s'),SGX('y'),SGX('m'),0 };
static const char K_N12[] = { SGX('d'),SGX('l'),SGX('o'),SGX('p'),SGX('e'),SGX('n'),0 };
static const char K_N13[] = { SGX('s'),SGX('t'),SGX('a'),SGX('t'),0 };
static const char K_N14[] = { SGX('l'),SGX('s'),SGX('t'),SGX('a'),SGX('t'),0 };
static const char K_N15[] = { SGX('a'),SGX('c'),SGX('c'),SGX('e'),SGX('s'),SGX('s'),0 };
static const char K_N16[] = { SGX('o'),SGX('p'),SGX('e'),SGX('n'),0 };
static const char K_N17[] = { SGX('p'),SGX('t'),SGX('r'),SGX('a'),SGX('c'),SGX('e'),0 };
static const char K_N18[] = { SGX('s'),SGX('y'),SGX('s'),SGX('c'),SGX('t'),SGX('l'),0 };
static const char K_N19[] = { SGX('_'),SGX('_'),SGX('s'),SGX('y'),SGX('s'),SGX('c'),SGX('t'),
                              SGX('l'),0 };
static const char K_N20[] = { SGX('s'),SGX('y'),SGX('s'),SGX('c'),SGX('t'),SGX('l'),SGX('b'),
                              SGX('y'),SGX('n'),SGX('a'),SGX('m'),SGX('e'),0 };
static const char K_N21[] = { SGX('c'),SGX('s'),SGX('o'),SGX('p'),SGX('s'),0 };
static const char K_N22[] = { SGX('t'),SGX('a'),SGX('s'),SGX('k'),SGX('_'),SGX('i'),SGX('n'),
                              SGX('f'),SGX('o'),0 };
static const char K_N23[] = { SGX('o'),SGX('p'),SGX('e'),SGX('n'),SGX('a'),SGX('t'),0 };
static const char K_N24[] = { SGX('f'),SGX('s'),SGX('t'),SGX('a'),SGX('t'),SGX('a'),SGX('t'),0 };
static const char K_N25[] = { SGX('_'),SGX('_'),SGX('g'),SGX('e'),SGX('t'),SGX('d'),SGX('i'),
                              SGX('r'),SGX('e'),SGX('n'),SGX('t'),SGX('r'),SGX('i'),SGX('e'),
                              SGX('s'),SGX('6'),SGX('4'),0 };

static void sg_xdec(char *dst, const char *src, size_t cap) {
    size_t i = 0;
    for (; src[i] && i + 1 < cap; i++) dst[i] = (char)(src[i] ^ 0x5D);
    dst[i] = 0;
}

/* ===================== 2) الحالة ===================== */
#define SG_MAX_IMG   2048
#define SG_MAX_ENT   4
#define SG_POOL      3

#ifndef SG_SELF_HASH
#  define SG_SELF_HASH 0ULL
#endif

static char g_kraez[24];
static char g_self[24];
static char g_pre[64];
static char g_fw[SG_POOL][24];
static char g_fk[SG_POOL][112];

struct sg_ent {
    uint32_t idx;
    uintptr_t lo, hi;
    struct mach_header_64 *hdr;
    const char *fake;
};

static struct sg_ent g_ent[SG_MAX_ENT];
static uint32_t g_ent_n;
static uint32_t g_real_count;
static int      g_ready;

static struct mach_header_64 *g_self_hdr;
static uintptr_t g_self_lo, g_self_hi;
static uintptr_t g_text_lo, g_text_hi;
static void     *g_libdyld_hdr;

static struct dyld_all_image_infos g_fake_infos;
static struct dyld_image_info      g_fake_info[SG_MAX_IMG];

static uint32_t (*real_dyld_image_count)(void);
static const char *(*real_dyld_get_image_name)(uint32_t);
static const struct mach_header *(*real_dyld_get_image_header)(uint32_t);
static intptr_t (*real_dyld_get_image_vmaddr_slide)(uint32_t);
static const struct dyld_all_image_infos *(*real_dyld_get_all_image_infos)(void);
static int (*real_dladdr)(const void *, Dl_info *);
static void *(*real_dlsym)(void *, const char *);
static void *(*real_dlopen)(const char *, int);
static int (*real_stat)(const char *, struct stat *);
static int (*real_lstat)(const char *, struct stat *);
static int (*real_fstatat)(int, const char *, struct stat *, int);
static int (*real_access)(const char *, int);
static int (*real_open)(const char *, int, ...);
static int (*real_openat)(int, const char *, int, ...);
static ssize_t (*real_getdirentries64)(int, void *, size_t, off_t *);
static int (*real_ptrace)(int, pid_t, caddr_t, int);
static int (*real_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int (*real___sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int (*real_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int (*real_csops)(pid_t, unsigned int, void *, size_t);
static kern_return_t (*real_task_info)(task_name_t, task_flavor_t, task_info_t,
                                       mach_msg_type_number_t *);

/* ===================== 3) مساعدات ===================== */
static const char *sg_base(const char *p) {
    const char *b = strrchr(p, '/');
    return b ? b + 1 : p;
}

static int sg_is_hidden(const char *p) {
    if (!p || !*p) return 0;
    const char *b = sg_base(p);
    if (g_kraez[0] && !strcmp(b, g_kraez)) return 1;
    if (g_self[0]  && !strcmp(b, g_self))  return 1;
    return 0;
}

static void sg_scan_range(struct mach_header_64 *mh, intptr_t slide,
                          uintptr_t *lo, uintptr_t *hi, uintptr_t *tlo, uintptr_t *thi) {
    *lo = UINTPTR_MAX;
    *hi = 0;
    uint8_t *p = (uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        struct load_command *lc = (struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)lc;
            uintptr_t a = (uintptr_t)slide + (uintptr_t)sc->vmaddr;
            uintptr_t b = a + (uintptr_t)sc->vmsize;
            if (a < *lo) *lo = a;
            if (b > *hi) *hi = b;
            if (tlo && !strcmp(sc->segname, "__TEXT")) { *tlo = a; *thi = b; }
        }
        if (lc->cmdsize < sizeof(struct load_command)) break;
        p += lc->cmdsize;
    }
}

static int sg_fake_taken(const char *name) {
    uint32_t c = real_dyld_image_count();
    for (uint32_t i = 0; i < c; i++) {
        const char *n = real_dyld_get_image_name(i);
        if (n && !strcmp(sg_base(n), name)) return 1;
    }
    return 0;
}

static void sg_refresh(void) {
    if (!real_dyld_image_count || !real_dyld_get_image_name ||
        !real_dyld_get_image_header || !real_dyld_get_image_vmaddr_slide) return;

    uint32_t c = real_dyld_image_count();

    int stale = (c != g_real_count);
    if (!stale) {
        for (uint32_t k = 0; k < g_ent_n; k++) {
            const char *n = real_dyld_get_image_name(g_ent[k].idx);
            const struct mach_header *h = real_dyld_get_image_header(g_ent[k].idx);
            if (!n || !sg_is_hidden(n) || (void *)h != (void *)g_ent[k].hdr) {
                stale = 1;
                break;
            }
        }
    }
    if (!stale) return;

    g_ent_n = 0;
    g_real_count = c;

    int slot = 0;
    for (uint32_t i = 0; i < c && g_ent_n < SG_MAX_ENT; i++) {
        const char *n = real_dyld_get_image_name(i);
        if (!n || !sg_is_hidden(n)) continue;

        struct mach_header_64 *mh = (struct mach_header_64 *)real_dyld_get_image_header(i);
        if (!mh) continue;

        struct sg_ent *e = &g_ent[g_ent_n];
        e->idx = i;
        e->hdr = mh;
        sg_scan_range(mh, real_dyld_get_image_vmaddr_slide(i), &e->lo, &e->hi, NULL, NULL);

        const char *pick = NULL;
        for (int k = 0; k < SG_POOL; k++) {
            int idx = (slot + k) % SG_POOL;
            if (g_fw[idx][0] && !sg_fake_taken(g_fw[idx])) { pick = g_fk[idx]; slot = idx + 1; break; }
        }
        if (!pick) pick = g_fk[0];
        e->fake = pick;

        g_ent_n++;
    }
}

static const struct sg_ent *sg_find(uintptr_t a) {
    for (uint32_t k = 0; k < g_ent_n; k++)
        if (a >= g_ent[k].lo && a < g_ent[k].hi) return &g_ent[k];
    return NULL;
}

static int sg_in_self(uintptr_t a) {
    return g_self_lo && a >= g_self_lo && a < g_self_hi;
}

static const struct dyld_all_image_infos *sg_build_infos(void) {
    if (!g_ready || !real_dyld_get_all_image_infos) return NULL;
    const struct dyld_all_image_infos *ri = real_dyld_get_all_image_infos();
    if (!ri || !ri->infoArray) return NULL;

    memcpy(&g_fake_infos, ri, sizeof(g_fake_infos));

    uint32_t n = ri->infoArrayCount;
    if (n > SG_MAX_IMG) n = SG_MAX_IMG;

    for (uint32_t i = 0; i < n; i++) {
        g_fake_info[i] = ri->infoArray[i];
        const char *p = g_fake_info[i].imageFilePath;
        if (p && sg_is_hidden(p)) {
            for (uint32_t k = 0; k < g_ent_n; k++) {
                if (g_ent[k].idx == i) { g_fake_info[i].imageFilePath = g_ent[k].fake; break; }
            }
        }
    }
    g_fake_infos.infoArrayCount = n;
    g_fake_infos.infoArray = g_fake_info;
    return &g_fake_infos;
}

static void sg_strip_traced(void *oldp, size_t *oldlenp) {
    if (!oldp || !oldlenp || *oldlenp < sizeof(struct kinfo_proc)) return;
    size_t n = *oldlenp / sizeof(struct kinfo_proc);
    struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
    for (size_t i = 0; i < n; i++) kp[i].kp_proc.p_flag &= ~P_TRACED;
}

static int sg_sysctl_is_proc(int *name, u_int nl) {
    return name && nl >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC &&
           (name[2] == KERN_PROC_PID || name[2] == KERN_PROC_ALL);
}

/* ===================== 4) hooks ===================== */
static uint32_t h_dyld_image_count(void) {
    if (!real_dyld_image_count) return 0;
    if (!g_ready) return real_dyld_image_count();
    sg_refresh();
    return g_real_count;
}

static const char *h_dyld_get_image_name(uint32_t i) {
    if (!real_dyld_get_image_name) return NULL;
    if (!g_ready) return real_dyld_get_image_name(i);
    sg_refresh();
    for (uint32_t k = 0; k < g_ent_n; k++)
        if (g_ent[k].idx == i) return g_ent[k].fake;
    return real_dyld_get_image_name(i);
}

static const struct mach_header *h_dyld_get_image_header(uint32_t i) {
    if (!real_dyld_get_image_header) return NULL;
    if (!g_ready) return real_dyld_get_image_header(i);
    sg_refresh();
    return real_dyld_get_image_header(i);
}

static intptr_t h_dyld_get_image_vmaddr_slide(uint32_t i) {
    if (!real_dyld_get_image_vmaddr_slide) return 0;
    if (!g_ready) return real_dyld_get_image_vmaddr_slide(i);
    sg_refresh();
    return real_dyld_get_image_vmaddr_slide(i);
}

static const struct dyld_all_image_infos *h_dyld_get_all_image_infos(void) {
    const struct dyld_all_image_infos *f = sg_build_infos();
    if (f) return f;
    return real_dyld_get_all_image_infos ? real_dyld_get_all_image_infos() : NULL;
}

static kern_return_t h_task_info(task_name_t t, task_flavor_t f, task_info_t out,
                                 mach_msg_type_number_t *cnt) {
    if (!real_task_info) return KERN_FAILURE;
    kern_return_t kr = real_task_info(t, f, out, cnt);
    if (kr == KERN_SUCCESS && f == TASK_DYLD_INFO && out) {
        const struct dyld_all_image_infos *fi = sg_build_infos();
        if (fi) {
            struct task_dyld_info *d = (struct task_dyld_info *)out;
            d->all_image_info_addr = (mach_vm_address_t)(uintptr_t)fi;
            d->all_image_info_size = sizeof(*fi);
        }
    }
    return kr;
}

struct sg_redirect { const char *nm; void *rep; };
static struct sg_redirect g_redir[10];
static int g_redir_n;

static void *h_dlsym(void *h, const char *name) {
    if (!real_dlsym) return NULL;
    if (name) {
        int wild = (h == RTLD_DEFAULT || h == RTLD_NEXT || h == g_libdyld_hdr);
        if (wild) {
            for (int i = 0; i < g_redir_n; i++)
                if (!strcmp(name, g_redir[i].nm)) return g_redir[i].rep;
        }
    }
    void *p = real_dlsym(h, name);
    if (p && g_ready) {
        if (h == RTLD_DEFAULT || h == RTLD_NEXT ||
            h == (void *)g_self_hdr || h == g_libdyld_hdr) {
            if (sg_in_self((uintptr_t)p) || sg_find((uintptr_t)p)) return NULL;
        }
    }
    return p;
}

static void *h_dlopen(const char *path, int flags) {
    void *h = real_dlopen ? real_dlopen(path, flags) : NULL;
    if (h) return h;
    if (!path) return NULL;
    if (sg_is_hidden(path)) {
        const char *b = sg_base(path);
        if (g_self[0] && !strcmp(b, g_self)) return (void *)g_self_hdr;
        for (uint32_t k = 0; k < g_ent_n; k++)
            if (g_kraez[0] && !strcmp(b, g_kraez)) return (void *)g_ent[k].hdr;
        return (void *)g_self_hdr;
    }
    return NULL;
}

static int h_dladdr(const void *addr, Dl_info *info) {
    if (!real_dladdr) return 0;
    int r = real_dladdr(addr, info);
    if (!info || !g_ready) return r;

    const struct sg_ent *e = sg_find((uintptr_t)addr);
    if (e) {
        info->dli_fname = e->fake;
        info->dli_fbase = (void *)e->hdr;
        info->dli_sname = NULL;
        info->dli_saddr = NULL;
        return 1;
    }
    return r;
}

static int h_stat(const char *p, struct stat *st) {
    if (sg_is_hidden(p)) { errno = ENOENT; return -1; }
    return real_stat ? real_stat(p, st) : -1;
}
static int h_lstat(const char *p, struct stat *st) {
    if (sg_is_hidden(p)) { errno = ENOENT; return -1; }
    return real_lstat ? real_lstat(p, st) : -1;
}
static int h_fstatat(int fd, const char *p, struct stat *st, int flag) {
    if (sg_is_hidden(p)) { errno = ENOENT; return -1; }
    return real_fstatat ? real_fstatat(fd, p, st, flag) : -1;
}
static int h_access(const char *p, int m) {
    if (sg_is_hidden(p)) { errno = ENOENT; return -1; }
    return real_access ? real_access(p, m) : -1;
}
static int h_open(const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    if (sg_is_hidden(p)) { errno = ENOENT; return -1; }
    return real_open ? real_open(p, flags, mode) : -1;
}
static int h_openat(int fd, const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    if (sg_is_hidden(p)) { errno = ENOENT; return -1; }
    return real_openat ? real_openat(fd, p, flags, mode) : -1;
}

static ssize_t h_getdirentries64(int fd, void *buf, size_t len, off_t *basep) {
    if (!real_getdirentries64) return -1;
    for (int tries = 0; tries < 4; tries++) {
        ssize_t r = real_getdirentries64(fd, buf, len, basep);
        if (r <= 0) return r;

        uint8_t *p = (uint8_t *)buf, *end = p + r, *w = (uint8_t *)buf;
        while (p + sizeof(struct dirent) <= end) {
            struct dirent *d = (struct dirent *)p;
            if (d->d_reclen == 0) break;
            if (!sg_is_hidden(d->d_name)) {
                if (w != p) memmove(w, p, d->d_reclen);
                w += d->d_reclen;
            }
            p += d->d_reclen;
        }
        ssize_t n = (ssize_t)(w - (uint8_t *)buf);
        if (n > 0) return n;
    }
    return 0;
}

static int h_ptrace(int req, pid_t pid, caddr_t addr, int data) {
    if (req == PT_DENY_ATTACH) return 0;
    return real_ptrace ? real_ptrace(req, pid, addr, data) : -1;
}

static int h_sysctl(int *name, u_int nl, void *oldp, size_t *oldlenp,
                    void *newp, size_t newlen) {
    if (!real_sysctl) return -1;
    int r = real_sysctl(name, nl, oldp, oldlenp, newp, newlen);
    if (r == 0 && sg_sysctl_is_proc(name, nl)) sg_strip_traced(oldp, oldlenp);
    return r;
}
static int h___sysctl(int *name, u_int nl, void *oldp, size_t *oldlenp,
                      void *newp, size_t newlen) {
    if (!real___sysctl) return -1;
    int r = real___sysctl(name, nl, oldp, oldlenp, newp, newlen);
    if (r == 0 && sg_sysctl_is_proc(name, nl)) sg_strip_traced(oldp, oldlenp);
    return r;
}
static int h_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                          void *newp, size_t newlen) {
    if (!real_sysctlbyname) return -1;
    int r = real_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (r == 0 && name && oldp && oldlenp &&
        (!strcmp(name, "kern.proc.pid") || !strcmp(name, "kern.proc.all")))
        sg_strip_traced(oldp, oldlenp);
    return r;
}

static int h_csops(pid_t pid, unsigned int ops, void *u, size_t s) {
    if (!real_csops) return -1;
    int r = real_csops(pid, ops, u, s);
    if (r == 0 && u && s >= sizeof(uint32_t) && ops == CS_OPS_STATUS) {
        pid_t me = getpid();
        if (pid == 0 || pid == me) *(uint32_t *)u &= ~CS_DEBUGGED;
    }
    return r;
}

/* ===================== 5) self-integrity ===================== */
static uint64_t sg_hash_text(void) {
    if (!g_text_lo || g_text_hi <= g_text_lo) return 0;
    uint64_t h = 14695981039346656037ULL;
    const uint8_t *p = (const uint8_t *)g_text_lo;
    for (uintptr_t a = g_text_lo; a < g_text_hi; a++, p++) {
        h ^
