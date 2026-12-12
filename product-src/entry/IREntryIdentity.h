// Shared production/HOST seam. No discovery, fallback, Objective-C, or Blocks.
#pragma once
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "IRVendorIdentity.h"

struct IREntryFailure { int code = 0; int posix = 0; const char *stage = "none"; };
static inline bool IRFail(IREntryFailure *e, int code, const char *stage, int err = 0) {
    if (e) { e->code = code; e->stage = stage; e->posix = err; } return false;
}
static inline bool IRSameInode(const struct stat &a, const struct stat &b) {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
static inline bool IRSameSnapshot(const struct stat &a, const struct stat &b) {
#if defined(__APPLE__)
#define IR_MTIME st_mtimespec
#define IR_CTIME st_ctimespec
#else
#define IR_MTIME st_mtim
#define IR_CTIME st_ctim
#endif
    return IRSameInode(a,b) && a.st_size == b.st_size && a.st_mode == b.st_mode &&
        a.st_nlink == b.st_nlink && a.IR_MTIME.tv_sec == b.IR_MTIME.tv_sec &&
        a.IR_MTIME.tv_nsec == b.IR_MTIME.tv_nsec && a.IR_CTIME.tv_sec == b.IR_CTIME.tv_sec &&
        a.IR_CTIME.tv_nsec == b.IR_CTIME.tv_nsec;
#undef IR_MTIME
#undef IR_CTIME
}
static inline bool IRPopFixed(char *path, const char *leaf) {
    char *last = strrchr(path, '/');
    if (!last || strcmp(last + 1, leaf)) return false;
    *last = 0; return true;
}
// Entry metadata/typed superclass is checked by the Foundation caller first.
// Normalize ONLY this proven loaded image; never try another jailbreak root.
static inline bool IRResolveSibling(const char *executable, const char *classImage,
                                    const char *localImage, const char *canonicalExecutable,
                                    char *out, size_t cap, IREntryFailure *e) {
    if (!executable || !classImage || !localImage || !canonicalExecutable || !out)
        return IRFail(e,130,"anchor.missing");
    struct stat declared, cls, local;
    if (stat(executable,&declared)) return IRFail(e,130,"anchor.executable.stat",errno);
    if (stat(classImage,&cls)) return IRFail(e,130,"anchor.class.stat",errno);
    if (stat(localImage,&local)) return IRFail(e,130,"anchor.local.stat",errno);
    if (!S_ISREG(declared.st_mode) || !IRSameInode(declared,cls) || !IRSameInode(declared,local))
        return IRFail(e,131,"anchor.image.identity");
    // The Foundation adapter normalizes the one declared path. Bind it back to
    // the original loaded image inode; never canonicalize/search alternative roots.
    if (canonicalExecutable[0] != '/' || strlen(canonicalExecutable) >= PATH_MAX ||
        strstr(canonicalExecutable,"/../") || strstr(canonicalExecutable,"/./") || strstr(canonicalExecutable,"//"))
        return IRFail(e,132,"anchor.canonical.syntax");
    char canonical[PATH_MAX]; strcpy(canonical,canonicalExecutable);
    struct stat canonicalStat;
    if (stat(canonical,&canonicalStat)) return IRFail(e,132,"anchor.canonical.stat",errno);
    if (!IRSameSnapshot(declared,canonicalStat)) return IRFail(e,131,"anchor.changed");
    if (!IRPopFixed(canonical,"InsulationInline120Prefs") ||
        !IRPopFixed(canonical,"InsulationInline120Prefs.bundle"))
        return IRFail(e,133,"anchor.name");
    const char *parent = strrchr(canonical,'/');
    if (!parent || strcmp(parent+1,"PreferenceBundles")) return IRFail(e,133,"anchor.parent");
    int n = snprintf(out,cap,"%s/InsulationPrefs.bundle",canonical);
    return (n >= 0 && (size_t)n < cap) || IRFail(e,133,"anchor.path.length",ENAMETOOLONG);
}

struct IRVendorFile {
    int fd = -1, directory = -1;
    char bundle[PATH_MAX] = {}, executable[PATH_MAX] = {};
    struct stat identity = {}, directoryIdentity = {};
    ~IRVendorFile() { if (fd >= 0) close(fd); if (directory >= 0) close(directory); }
    IRVendorFile() = default;
    IRVendorFile(const IRVendorFile &) = delete;
    IRVendorFile &operator=(const IRVendorFile &) = delete;
};
static inline bool IROpenVendor(const char *bundle, IRVendorFile &f, IREntryFailure *e) {
    if (!bundle || strlen(bundle) >= sizeof(f.bundle)) return IRFail(e,101,"vendor.path",ENAMETOOLONG);
    strcpy(f.bundle,bundle);
    int n = snprintf(f.executable,sizeof(f.executable),"%s/InsulationPrefs",bundle);
    if (n < 0 || (size_t)n >= sizeof(f.executable)) return IRFail(e,101,"vendor.path",ENAMETOOLONG);
    f.directory = open(bundle,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (f.directory < 0) return IRFail(e,101,"vendor.bundle.open",errno);
    if (fstat(f.directory,&f.directoryIdentity)) return IRFail(e,102,"vendor.bundle.fstat",errno);
    f.fd = openat(f.directory,"InsulationPrefs",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (f.fd < 0) return IRFail(e,101,"vendor.executable.open",errno);
    if (fstat(f.fd,&f.identity)) return IRFail(e,102,"vendor.executable.fstat",errno);
    if (!S_ISREG(f.identity.st_mode) || f.identity.st_nlink != 1 || f.identity.st_size != 274608 ||
        (f.identity.st_mode & 0022)) return IRFail(e,102,"vendor.type-size-mode");
    return true;
}
static inline bool IRVendorStillCurrent(const IRVendorFile &f, IREntryFailure *e) {
    struct stat path, dir, held;
    if (lstat(f.executable,&path)) return IRFail(e,108,"vendor.path.lstat",errno);
    if (lstat(f.bundle,&dir)) return IRFail(e,108,"vendor.bundle.lstat",errno);
    if (fstat(f.fd,&held)) return IRFail(e,108,"vendor.held.fstat",errno);
    if (!S_ISREG(path.st_mode) || !S_ISDIR(dir.st_mode) ||
        !IRSameSnapshot(f.identity,path) || !IRSameSnapshot(f.identity,held) ||
        !IRSameInode(f.directoryIdentity,dir)) return IRFail(e,108,"vendor.frozen.identity");
    return true;
}
typedef void (*IRVendorHash)(const unsigned char *, size_t, unsigned char *, unsigned);
static inline bool IRVerifyVendorBytes(unsigned char *bytes, size_t length, IRVendorHash hash, IREntryFailure *e) {
    if (length != 274608) return IRFail(e,102,"vendor.bytes.size");
    for (const IRVendorPage &page : IRVendorPages) {
        unsigned char digest[32];
        if (page.offset + page.length > length || page.hashOffset + page.hashSize > length)
            return IRFail(e,104,"vendor.page.range");
        hash(bytes+page.offset,page.length,digest,page.hashType);
        if (memcmp(digest,bytes+page.hashOffset,page.hashSize)) {
            // The observed arm64e file has an updated SHA256 page0 digest but
            // retains the original SHA1 companion. Accept only that exact
            // structural case: prove current SHA256, and prove SHA1 against
            // the same page with ONLY the known original-zero padding restored.
            // The normalized whole-file SHA256 below remains mandatory.
            if (page.offset != 147456 || page.length != 4096 || page.hashOffset != 272630 ||
                page.hashType != 1 || page.hashSize != 20)
                return IRFail(e,105,"vendor.page.hash");
            unsigned char current256[32]; hash(bytes+147456,4096,current256,2);
            if (memcmp(current256,bytes+273588,32)) return IRFail(e,105,"vendor.page.hash");
            unsigned char originalPage[4096]; memcpy(originalPage,bytes+147456,4096);
            memset(originalPage+128,0,8);
            unsigned char originalSHA1[32]; hash(originalPage,4096,originalSHA1,1);
            if (memcmp(originalSHA1,bytes+272630,20)) return IRFail(e,105,"vendor.page.hash");
        }
    }
    for (const IRVendorMask &mask : IRVendorMasks) {
        if (mask.offset + mask.length > length) return IRFail(e,106,"vendor.mask.range");
        memset(bytes+mask.offset,0,mask.length);
    }
    unsigned char digest[32]; hash(bytes,length,digest,2);
    static const char digits[] = "0123456789abcdef";
    char hex[65];
    for (size_t i=0; i<32; ++i) { hex[i*2]=digits[digest[i]>>4]; hex[i*2+1]=digits[digest[i]&15]; }
    hex[64]=0;
    return !strcmp(hex,IRVendorNormalizedSHA) || IRFail(e,107,"vendor.normalized.hash");
}
static inline bool IRReadVerifyVendor(const IRVendorFile &f, IRVendorHash hash, IREntryFailure *e) {
    unsigned char *bytes = (unsigned char *)malloc(274608);
    if (!bytes) return IRFail(e,103,"vendor.allocate",ENOMEM);
    size_t total=0; bool ok=true;
    while (total<274608) {
        ssize_t n=pread(f.fd,bytes+total,274608-total,(off_t)total);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) { IRFail(e,103,"vendor.read",n<0 ? errno : 0); ok=false; break; }
        total+=(size_t)n;
    }
    unsigned char extra; ssize_t tail;
    do { tail=pread(f.fd,&extra,1,274608); } while (tail<0 && errno==EINTR);
    if (ok && tail!=0) { IRFail(e,103,"vendor.read.tail",tail<0 ? errno : 0); ok=false; }
    if (ok) ok=IRVendorStillCurrent(f,e);
    if (ok) ok=IRVerifyVendorBytes(bytes,total,hash,e);
    free(bytes); return ok;
}
static inline bool IRImageMatchesVendor(const IRVendorFile &f, const char *image, IREntryFailure *e) {
    if (!image) return IRFail(e,122,"vendor.class.image.missing");
    struct stat actual;
    if (stat(image,&actual)) return IRFail(e,122,"vendor.class.image.stat",errno);
    if (!IRSameSnapshot(f.identity,actual)) return IRFail(e,122,"vendor.class.image.identity");
    return IRVendorStillCurrent(f,e);
}
