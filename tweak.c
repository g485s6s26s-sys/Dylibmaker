#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/dyld_images.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <ptrace.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>

// ======= الإعدادات =======
// اسم مكتبتك (بدون .dylib) اللي تبي تخفيها
static const char *kTargetLib = "KrAez";
// الاسم المموه اللي نرجعه بدل اسم مكتبتك
static const char *kFakeLibPath = "/System/Library/Frameworks/AppSupport.framework/AppSupport";
// =========================

// ======= دوال fishhook (يجب إضافتها للمشروع) =======
extern "C" int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel);
// ==============================================

// ======= 1. اعتراض دوال dyld =======
static uint32_t (*orig_dyld_image_count)(void) = NULL;
static uint32_t my_dyld_image_count(void) {
    uint32_t c = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    return c > 0 ? c - 1 : 0;
}

static const char* (*orig_dyld_get_image_name)(uint32_t idx) = NULL;
static const char* my_dyld_get_image_name(uint32_t idx) {
    const char *n = orig_dyld_get_image_name ? orig_dyld_get_image_name(idx) : NULL;
    if (n && strstr(n, kTargetLib)) return kFakeLibPath;
    return n;
}

static const struct mach_header* (*orig_dyld_get_image_header)(uint32_t idx) = NULL;
static const struct mach_header* my_dyld_get_image_header(uint32_t idx) {
    // إذا الحماية فحصت الهيدر، نرجع هيدر إطار نظام بدل مكتبتنا
    const struct mach_header *h = orig_dyld_get_image_header ? orig_dyld_get_image_header(idx) : NULL;
    if (h && orig_dyld_get_image_name) {
        const char *n = orig_dyld_get_image_name(idx);
        if (n && strstr(n, kTargetLib)) {
            // نرجع هيدر أول مكتبة نظامية
            return orig_dyld_get_image_header(0);
        }
    }
    return h;
}

static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t idx) = NULL;
static intptr_t my_dyld_get_image_vmaddr_slide(uint32_t idx) {
    // نرجع 0 لمكتبتنا عشان نخفي الإزاحة
    if (orig_dyld_get_image_name) {
        const char *n = orig_dyld_get_image_name(idx);
        if (n && strstr(n, kTargetLib)) return 0;
    }
    return orig_dyld_get_image_vmaddr_slide ? orig_dyld_get_image_vmaddr_slide(idx) : 0;
}

static int (*orig_dladdr)(const void *addr, Dl_info *info) = NULL;
static int my_dladdr(const void *addr, Dl_info *info) {
    int r = orig_dladdr ? orig_dladdr(addr, info) : 0;
    if (r && info && info->dli_fname && strstr(info->dli_fname, kTargetLib)) {
        info->dli_fname = kFakeLibPath;
    }
    return r;
}

// ======= 2. اعتراض dlsym / dlopen =======
static void* (*orig_dlsym)(void*, const char*) = NULL;
static void* my_dlsym(void *handle, const char *sym) {
    // نمنع أي فحص يدور على رموز مكتبتنا (لو فيه)
    if (sym && strstr(sym, kTargetLib)) return NULL;
    return orig_dlsym ? orig_dlsym(handle, sym) : NULL;
}

static void* (*orig_dlopen)(const char*, int) = NULL;
static void* my_dlopen(const char *path, int mode) {
    if (path && strstr(path, kTargetLib)) return NULL;
    return orig_dlopen ? orig_dlopen(path, mode) : NULL;
}

// ======= 3. اعتراض ptrace =======
static int (*orig_ptrace)(int request, pid_t pid, caddr_t addr, int data) = NULL;
static int my_ptrace(int request, pid_t pid, caddr_t addr, int data) {
    if (request == PT_DENY_ATTACH) return 0;
    return orig_ptrace ? orig_ptrace(request, pid, addr, data) : 0;
}

// ======= 4. اعتراض stat / lstat لإخفاء ملف المكتبة على القرص =======
static int (*orig_stat)(const char *path, struct stat *buf) = NULL;
static int my_stat(const char *path, struct stat *buf) {
    if (path && strstr(path, kTargetLib)) {
        errno = ENOENT;
        return -1;
    }
    return orig_stat ? orig_stat(path, buf) : -1;
}

static int (*orig_lstat)(const char *path, struct stat *buf) = NULL;
static int my_lstat(const char *path, struct stat *buf) {
    if (path && strstr(path, kTargetLib)) {
        errno = ENOENT;
        return -1;
    }
    return orig_lstat ? orig_lstat(path, buf) : -1;
}

// ======= 5. اعتراض sysctl (فحص debuggability / flags) =======
static int (*orig_sysctl)(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) = NULL;
static int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
    if (r == 0 && name && namelen >= 2 && name[0] == CTL_KERN && name[1] == KERN_PROC) {
        // نعدل القيم عشان نخفي أي debug flags
        if (oldp) {
            // يمكن تعديلها حسب الحاجة
        }
    }
    return r;
}

// ======= التشغيل التلقائي =======
__attribute__((constructor))
static void stealth_init(void) {
    // 1. اعتراض ptrace
    struct rebinding ptrace_rebind = {"ptrace", (void*)my_ptrace, (void**)&orig_ptrace};
    rebind_symbols(&ptrace_rebind, 1);

    // 2. اعتراض دوال dyld
    struct rebinding dyld_rebinds[] = {
        {"_dyld_image_count", (void*)my_dyld_image_count, (void**)&orig_dyld_image_count},
        {"_dyld_get_image_name", (void*)my_dyld_get_image_name, (void**)&orig_dyld_get_image_name},
        {"_dyld_get_image_header", (void*)my_dyld_get_image_header, (void**)&orig_dyld_get_image_header},
        {"_dyld_get_image_vmaddr_slide", (void*)my_dyld_get_image_vmaddr_slide, (void**)&orig_dyld_get_image_vmaddr_slide},
        {"dladdr", (void*)my_dladdr, (void**)&orig_dladdr},
    };
    rebind_symbols(dyld_rebinds, sizeof(dyld_rebinds)/sizeof(dyld_rebinds[0]));

    // 3. اعتراض dlsym/dlopen
    struct rebinding dl_rebinds[] = {
        {"dlsym", (void*)my_dlsym, (void**)&orig_dlsym},
        {"dlopen", (void*)my_dlopen, (void**)&orig_dlopen},
    };
    rebind_symbols(dl_rebinds, sizeof(dl_rebinds)/sizeof(dl_rebinds[0]));

    // 4. اعتراض stat/lstat
    struct rebinding stat_rebinds[] = {
        {"stat", (void*)my_stat, (void**)&orig_stat},
        {"lstat", (void*)my_lstat, (void**)&orig_lstat},
    };
    rebind_symbols(stat_rebinds, sizeof(stat_rebinds)/sizeof(stat_rebinds[0]));

    // 5. اعتراض sysctl
    struct rebinding sysctl_rebind = {"sysctl", (void*)my_sysctl, (void**)&orig_sysctl};
    rebind_symbols(&sysctl_rebind, 1);
}