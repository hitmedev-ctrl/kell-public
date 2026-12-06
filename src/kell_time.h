/* kell_time.h — POSIX portability shim for the Kell public tools.
 * On Windows this is a pass-through to <windows.h>. On Linux/POSIX it
 * provides just enough Win32 surface for the tools to compile and run:
 *   QueryPerformanceFrequency / QueryPerformanceCounter  (clock_gettime MONOTONIC)
 *   FindFirstFileA / FindNextFileA / FindClose            (dirent.h)
 *   WIN32_FIND_DATAA, HANDLE, INVALID_HANDLE_VALUE,
 *   FILE_ATTRIBUTE_DIRECTORY, TRUE/FALSE
 * Anything beyond this belongs in a real port, not this header.
 */
#ifndef KELL_TIME_H
#define KELL_TIME_H

#ifdef _WIN32
#include <windows.h>
#else

#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>

typedef int BOOL;
typedef void *HANDLE;
#ifndef TRUE
#define TRUE 1
#define FALSE 0
#endif
#ifndef NULL
#define NULL ((void *)0)
#endif

typedef struct { int64_t QuadPart; } LARGE_INTEGER;

static inline BOOL QueryPerformanceFrequency(LARGE_INTEGER *f) {
    f->QuadPart = 1000000000LL; /* nanosecond units */
    return TRUE;
}

static inline BOOL QueryPerformanceCounter(LARGE_INTEGER *c) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    c->QuadPart = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return TRUE;
}

/* --- FindFirstFileA compat -------------------------------------------- */

typedef uint32_t DWORD;
typedef DWORD *LPDWORD;

typedef struct {
    char cFileName[512];
    DWORD dwFileAttributes;
} WIN32_FIND_DATAA;

#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define FILE_ATTRIBUTE_DIRECTORY 0x10u
#define MAX_PATH_KELL 1024

typedef struct {
    DIR *d;
    char dir[MAX_PATH_KELL];
    char ext[64];
    int has_ext;
} KELL_FIND;

/* pattern looks like "dir\\*.ext" or "dir/*.ext"; we scan dir for suffix */
static inline HANDLE FindFirstFileA(const char *pattern, WIN32_FIND_DATAA *fd) {
    KELL_FIND *k = (KELL_FIND *)calloc(1, sizeof(KELL_FIND));
    if (!k) return INVALID_HANDLE_VALUE;
    const char *star = strrchr(pattern, '*');
    const char *bs = strrchr(pattern, '\\');
    const char *fs = strrchr(pattern, '/');
    const char *sep = (bs && fs) ? (bs > fs ? bs : fs) : (bs ? bs : fs);
    size_t dl = sep ? (size_t)(sep - pattern) : strlen(pattern);
    if (dl >= sizeof(k->dir)) dl = sizeof(k->dir) - 1;
    memcpy(k->dir, pattern, dl);
    k->dir[dl] = '\0';
    /* strip trailing separators */
    while (dl && (k->dir[dl - 1] == '/' || k->dir[dl - 1] == '\\'))
        k->dir[--dl] = '\0';
    if (star) {
        const char *dot = strrchr(star, '.');
        if (dot) {
            snprintf(k->ext, sizeof(k->ext), "%s", dot); /* ".lean" */
            k->has_ext = 1;
        }
    }
    k->d = opendir(k->dir[0] ? k->dir : ".");
    if (!k->d) { free(k); return INVALID_HANDLE_VALUE; }
    return (HANDLE)k;
}

static inline BOOL FindNextFileA(HANDLE h, WIN32_FIND_DATAA *fd) {
    KELL_FIND *k = (KELL_FIND *)h;
    struct dirent *e;
    while ((e = readdir(k->d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (k->has_ext) {
            size_t nl = strlen(e->d_name), el = strlen(k->ext);
            if (nl < el || strcmp(e->d_name + nl - el, k->ext)) continue;
        }
        snprintf(fd->cFileName, sizeof(fd->cFileName), "%s", e->d_name);
        /* d_type may be DT_UNKNOWN on some FS; fall back to stat */
        char full[MAX_PATH_KELL];
        snprintf(full, sizeof(full), "%s/%s", k->dir[0] ? k->dir : ".", e->d_name);
        struct stat st;
        fd->dwFileAttributes =
            (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) ? FILE_ATTRIBUTE_DIRECTORY : 0;
        return TRUE;
    }
    return FALSE;
}

static inline BOOL FindClose(HANDLE h) {
    KELL_FIND *k = (KELL_FIND *)h;
    if (k->d) closedir(k->d);
    free(k);
    return TRUE;
}

#endif /* !_WIN32 */
#endif /* KELL_TIME_H */
