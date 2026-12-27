// SPDX-License-Identifier: AGPL-3.0-only
// Inject one storage fault under a disposable installed reader's task anchor.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static char created[PATH_MAX];
static struct stat created_identity;
static bool witnessed;

static bool selected(const char *name)
{
    const char *stage = getenv("PONSONBY_FIXTURE_FAULT");
    const char *armed = getenv("PONSONBY_FIXTURE_ARM");
    return stage && armed && !strcmp(stage, name) && access(armed, F_OK) == 0;
}

static const char *marker_name(const char *path)
{
    const char *anchor = getenv("PONSONBY_FIXTURE_ANCHOR");
    if (!anchor)
        return NULL;
    size_t length = strlen(anchor);
    if (strncmp(path, anchor, length) || path[length] != '/')
        return NULL;
    const char *name = path + length + 1;
    size_t name_length = strlen(name);
    if (name_length <= strlen("calendar-.pending") || strchr(name, '/') ||
        strncmp(name, "calendar-", strlen("calendar-")) ||
        strcmp(name + name_length - strlen(".pending"), ".pending"))
        return NULL;
    return name;
}

static void record(const char *stage, const char *path)
{
    const char *fd = getenv("PONSONBY_FIXTURE_RECEIPT_FD");
    const char *name = marker_name(path);
    if (fd && name) {
        struct stat observed;
        uintmax_t inode = lstat(path, &observed) == 0 ? (uintmax_t) observed.st_ino : 0;
        witnessed = dprintf(atoi(fd), "%s %s %" PRIuMAX "\n", stage, name, inode) > 0;
    }
}

static bool fd_path(int fd, char path[PATH_MAX])
{
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t length = readlink(link, path, PATH_MAX - 1);
    if (length < 0 || length == PATH_MAX - 1)
        return false;
    path[length] = '\0';
    return true;
}

static const char *absolute_path(int dirfd, const char *path, char result[PATH_MAX])
{
    if (path[0] == '/')
        return path;
    char directory[PATH_MAX];
    if (dirfd == AT_FDCWD ? getcwd(directory, sizeof(directory)) == NULL : !fd_path(dirfd, directory))
        return path;
    int length = snprintf(result, PATH_MAX, "%s/%s", directory, path);
    return length >= 0 && length < PATH_MAX ? result : path;
}

static int (*libc_open(void))(const char *, int, ...)
{
    return dlsym(RTLD_NEXT, "open");
}

static bool seed_existing(const char *path)
{
    static const char sentinel[] = "fictional preexisting marker\n";
    int fd = libc_open()(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0)
        return false;
    bool written = write(fd, sentinel, sizeof(sentinel) - 1) == sizeof(sentinel) - 1;
    return close(fd) == 0 && written;
}

static bool fixture_path(const char *path)
{
    const char *anchor = getenv("PONSONBY_FIXTURE_ANCHOR");
    return marker_name(path) || (anchor && !strcmp(path, anchor));
}

static bool open_fault(const char *path, int flags)
{
    if (witnessed)
        return false;
    if (marker_name(path) && (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) && selected("create")) {
        record("create", path);
        return true;
    }
    const char *anchor = getenv("PONSONBY_FIXTURE_ANCHOR");
    if (created[0] && anchor && !strcmp(path, anchor) && selected("directory-open")) {
        record("directory-open", created);
        return true;
    }
    return false;
}

static bool before_open(const char *path, int flags, bool *seeded)
{
    *seeded = false;
    pthread_mutex_lock(&lock);
    if (open_fault(path, flags)) {
        pthread_mutex_unlock(&lock);
        errno = EIO;
        return false;
    }
    if (!witnessed && marker_name(path) && (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)
        && selected("existing"))
        *seeded = seed_existing(path);
    return true;
}

static int after_open(const char *path, int flags, bool seeded, int fd, int result_errno)
{
    if (!witnessed && marker_name(path) && (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
        if (seeded && fd < 0 && result_errno == EEXIST)
            record("existing", path);
        if (fd >= 0 && !created[0] &&
            (selected("clean") || selected("file-sync") || selected("directory-open")
             || selected("directory-sync") || selected("replacement") || selected("missing-marker"))
            && fstat(fd, &created_identity) == 0)
            snprintf(created, sizeof(created), "%s", path);
    }
    pthread_mutex_unlock(&lock);
    errno = result_errno;
    return fd;
}

static int open_mode(int flags, va_list args)
{
    // Forward the variadic mode for callers outside the fixture as well.
    return ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) ? va_arg(args, int) : 0;
}

#define WRAP_OPEN(name) \
    int name(const char *path, int flags, ...) { \
        int (*real_open)(const char *, int, ...) = dlsym(RTLD_NEXT, #name); \
        va_list args; \
        va_start(args, flags); \
        int mode = open_mode(flags, args); \
        va_end(args); \
        if (!getenv("PONSONBY_FIXTURE_ANCHOR")) \
            return real_open(path, flags, mode); \
        char resolved[PATH_MAX]; \
        const char *full = absolute_path(AT_FDCWD, path, resolved); \
        if (!fixture_path(full)) \
            return real_open(path, flags, mode); \
        bool seeded; \
        if (!before_open(full, flags, &seeded)) \
            return -1; \
        int fd = real_open(path, flags, mode); \
        return after_open(full, flags, seeded, fd, errno); \
    }

#define WRAP_OPENAT(name) \
    int name(int dirfd, const char *path, int flags, ...) { \
        int (*real_open)(int, const char *, int, ...) = dlsym(RTLD_NEXT, #name); \
        va_list args; \
        va_start(args, flags); \
        int mode = open_mode(flags, args); \
        va_end(args); \
        if (!getenv("PONSONBY_FIXTURE_ANCHOR")) \
            return real_open(dirfd, path, flags, mode); \
        char resolved[PATH_MAX]; \
        const char *full = absolute_path(dirfd, path, resolved); \
        if (!fixture_path(full)) \
            return real_open(dirfd, path, flags, mode); \
        bool seeded; \
        if (!before_open(full, flags, &seeded)) \
            return -1; \
        int fd = real_open(dirfd, path, flags, mode); \
        return after_open(full, flags, seeded, fd, errno); \
    }

WRAP_OPEN(open)
WRAP_OPEN(open64)
WRAP_OPENAT(openat)
WRAP_OPENAT(openat64)

static bool replace_marker(const char *path)
{
    // Preserve the contents and permissions while changing the identity seen by the reader.
    char replacement[PATH_MAX];
    int length = snprintf(replacement, sizeof(replacement), "%s.fixture", path);
    if (length < 0 || length >= (int) sizeof(replacement))
        return false;
    int original = libc_open()(path, O_RDONLY | O_NOFOLLOW);
    if (original < 0)
        return false;
    struct stat original_status;
    if (fstat(original, &original_status) != 0 || !S_ISREG(original_status.st_mode)
        || original_status.st_size < 0 || original_status.st_size > 4096) {
        close(original);
        return false;
    }
    int copy = libc_open()(replacement, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (copy < 0) {
        close(original);
        return false;
    }
    char bytes[512];
    ssize_t count;
    bool copied = true;
    while ((count = read(original, bytes, sizeof(bytes))) > 0) {
        if (write(copy, bytes, (size_t) count) != count) {
            copied = false;
            break;
        }
    }
    int (*sync_file)(int) = dlsym(RTLD_NEXT, "fsync");
    bool ready = copied && count == 0 && fchmod(copy, original_status.st_mode & 0777) == 0
                 && sync_file(copy) == 0;
    bool closed = close(copy) == 0;
    bool replaced = ready && closed && rename(replacement, path) == 0;
    close(original);
    if (!replaced)
        unlink(replacement);
    return replaced;
}

static bool remove_created_marker(void)
{
    struct stat current;
    return lstat(created, &current) == 0 && S_ISREG(current.st_mode)
           && current.st_dev == created_identity.st_dev && current.st_ino == created_identity.st_ino
           && unlink(created) == 0;
}

static int inject_sync(int fd, int (*real_sync)(int))
{
    const char *anchor = getenv("PONSONBY_FIXTURE_ANCHOR");
    char path[PATH_MAX];
    if (!anchor || !fd_path(fd, path) || !fixture_path(path))
        return real_sync(fd);
    pthread_mutex_lock(&lock);
    bool marker = created[0] && !strcmp(path, created);
    bool directory = created[0] && !strcmp(path, anchor);
    if (!witnessed && ((marker && selected("file-sync")) || (directory && selected("directory-sync")))) {
        record(marker ? "file-sync" : "directory-sync", created);
        pthread_mutex_unlock(&lock);
        errno = EIO;
        return -1;
    }
    int result = real_sync(fd);
    int result_errno = errno;
    if (!witnessed && !result && directory) {
        if (selected("clean"))
            record("clean", created);
        if (selected("replacement") && replace_marker(created))
            record("replacement", created);
        if (selected("missing-marker") && remove_created_marker())
            record("missing-marker", created);
    }
    pthread_mutex_unlock(&lock);
    errno = result_errno;
    return result;
}

int fsync(int fd)
{
    return inject_sync(fd, dlsym(RTLD_NEXT, "fsync"));
}

int fdatasync(int fd)
{
    return inject_sync(fd, dlsym(RTLD_NEXT, "fdatasync"));
}
