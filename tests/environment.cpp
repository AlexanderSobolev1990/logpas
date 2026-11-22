// Only the test executable links these wrappers. Never redirect production
// storage through an environment option or touch the user's real vault.
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <cstdarg>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <atomic>
#include <cstdio>
#include <ctime>
#include <sys/prctl.h>
#include <signal.h>
#include <poll.h>
extern "C" char* __real_getenv(const char*);
extern "C" int __real_rename(const char*, const char*);
extern "C" int __real_open(const char*, int, ...);
extern "C" int __real_openat(int, const char*, int, ...);
extern "C" int __real_renameat(int, const char*, int, const char*);
extern "C" int __real_fsync(int);
extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" ssize_t __real_read(int, void*, size_t);
extern "C" ssize_t __real___read_chk(int, void*, size_t, size_t);
extern "C" int __real_ppoll(pollfd*, nfds_t, const timespec*, const sigset_t*);
extern "C" int __real___ppoll_chk(pollfd*, nfds_t, const timespec*, const sigset_t*, size_t);
extern "C" int __real_link(const char*, const char*);
extern "C" int __real_close(int);
extern "C" int __real_clock_gettime(clockid_t, timespec*);
extern "C" int __real_prctl(int, ...);
extern "C" int __real_sodium_mlock(void*, size_t);
extern "C" int __wrap_sodium_mlock(void* pointer, size_t size) {
    if (__real_getenv("LOGPAS_TEST_MLOCK_ERROR")) { errno = ENOMEM; return -1; }
    return __real_sodium_mlock(pointer, size);
}
extern "C" int __wrap_clock_gettime(clockid_t clock, timespec* value) {
    const int result = __real_clock_gettime(clock, value);
    const char* path = __real_getenv("LOGPAS_TEST_CLOCK_FILE");
    if (result != 0 || clock != CLOCK_BOOTTIME || !path) return result;
    const int fd = __real_open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return result;
    char bytes[32]{};
    const ssize_t size = read(fd, bytes, sizeof(bytes) - 1);
    __real_close(fd);
    if (size > 0) {
        const long offset = std::strtol(bytes, nullptr, 10);
        if (offset > 0 && offset < 1000000000) value->tv_sec += offset;
    }
    return result;
}
extern "C" int __wrap_prctl(int option, ...) {
    va_list args; va_start(args, option);
    const auto a = va_arg(args, unsigned long), b = va_arg(args, unsigned long);
    const auto c = va_arg(args, unsigned long), d = va_arg(args, unsigned long);
    va_end(args);
    if (option == PR_SET_DUMPABLE && __real_getenv("LOGPAS_TEST_PRIVACY_ERROR")) {
        errno = EPERM; return -1;
    }
    const int result = __real_prctl(option, a, b, c, d);
    const char* root = __real_getenv("LOGPAS_TEST_HOME");
    if (option == PR_GET_DUMPABLE && root && __real_getenv("LOGPAS_TEST_PRIVACY_REPORT")) {
        char path[4096], value[32];
        std::snprintf(path, sizeof(path), "%s/privacy-%ld", root, static_cast<long>(getpid()));
        const int size = std::snprintf(value, sizeof(value), "%d\n", result);
        const int fd = __real_open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) { __real_write(fd, value, size); __real_close(fd); }
    }
    return result;
}
static std::atomic<bool> replaced{false};
static void pause_save(const char* phase) {
    const char* pause = __real_getenv("LOGPAS_TEST_PAUSE_AT");
    const char* root = __real_getenv("LOGPAS_TEST_HOME");
    if (!pause || !root || std::strcmp(pause, phase) != 0) return;
    char ready[4096], resume[4096];
    std::snprintf(ready, sizeof(ready), "%s/save-paused", root);
    std::snprintf(resume, sizeof(resume), "%s/save-resume", root);
    const int fd = __real_open(ready, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) __real_close(fd);
    for (unsigned attempt = 0; attempt < 500 && access(resume, F_OK) != 0; ++attempt) usleep(20000);
}
static bool save_fault(const char* phase) {
    const char* fault = __real_getenv("LOGPAS_TEST_SAVE_FAULT");
    return fault && std::strcmp(fault, phase) == 0;
}
static bool export_fault(const char* phase) {
    const char* fault = __real_getenv("LOGPAS_TEST_EXPORT_FAULT");
    return fault && std::strcmp(fault, phase) == 0;
}
static bool descriptor_contains(int fd, const char* fragment) {
    char descriptor[64], path[4096];
    std::snprintf(descriptor, sizeof(descriptor), "/proc/self/fd/%d", fd);
    const ssize_t size = readlink(descriptor, path, sizeof(path) - 1);
    if (size < 0) return false;
    path[size] = '\0';
    return std::strstr(path, fragment) != nullptr;
}
static bool temporary_vault(int fd) { return descriptor_contains(fd, "/vault.tmp."); }
static bool temporary_export(int fd) { return descriptor_contains(fd, "/vault.json.tmp."); }
static std::atomic<bool> input_signal_sent{false};
static int input_signal(const char* phase) {
    const char* selected = __real_getenv("LOGPAS_TEST_INPUT_SIGNAL_AT");
    const char* number = __real_getenv("LOGPAS_TEST_INPUT_SIGNAL");
    if (!selected || !number || std::strcmp(selected, phase)) return 0;
    const int signal = std::atoi(number);
    if (signal != SIGINT && signal != SIGTERM && signal != SIGHUP && signal != SIGQUIT) return 0;
    return input_signal_sent.exchange(true) ? 0 : signal;
}
static void before_terminal_read(int fd, void* data, size_t size) {
    if (isatty(fd)) {
        const int signal = input_signal("read");
        if (signal) {
            // Consume a synthetic wake-up byte, then deliver the signal just
            // before the actual read. The old blocking reader hung here.
            __real_read(fd, data, size);
            raise(signal);
        }
    }
}
static void before_terminal_wait(pollfd* fds, nfds_t count) {
    if (count && isatty(fds[0].fd)) {
        const int signal = input_signal("wait");
        if (signal) raise(signal);
    }
}
extern "C" ssize_t __wrap_read(int fd, void* data, size_t size) {
    before_terminal_read(fd, data, size);
    return __real_read(fd, data, size);
}
extern "C" int __wrap_ppoll(pollfd* fds, nfds_t count, const timespec* timeout, const sigset_t* mask) {
    before_terminal_wait(fds, count);
    return __real_ppoll(fds, count, timeout, mask);
}
// FORTIFY can select these entry points under sanitizer instrumentation.
// Exercise the same race without disabling libc's original bounds checks.
extern "C" ssize_t __wrap___read_chk(int fd, void* data, size_t size, size_t capacity) {
    if (size <= capacity) before_terminal_read(fd, data, size);
    return __real___read_chk(fd, data, size, capacity);
}
extern "C" int __wrap___ppoll_chk(pollfd* fds, nfds_t count, const timespec* timeout,
                                  const sigset_t* mask, size_t capacity) {
    if (count <= capacity / sizeof(pollfd)) before_terminal_wait(fds, count);
    return __real___ppoll_chk(fds, count, timeout, mask, capacity);
}
extern "C" char* __wrap_getenv(const char* name) {
    const char* replacement = nullptr;
    if (std::strcmp(name, "HOME") == 0) replacement = "LOGPAS_TEST_HOME";
    if (std::strcmp(name, "XDG_RUNTIME_DIR") == 0) replacement = "LOGPAS_TEST_RUNTIME";
    if (replacement) {
        char* value = __real_getenv(replacement);
        if (value && *value) return value;
    }
    return __real_getenv(name);
}
extern "C" int __wrap_rename(const char* source, const char* destination) {
    if (std::strstr(source, "/vault.tmp.")) pause_save("before-replace");
    if ((save_fault("rename-backup") && std::strstr(source, "/vault.bak.tmp")) ||
        (save_fault("replace") && std::strstr(source, "/vault.tmp.")) ||
        (save_fault("replace-rekey-backup") && std::strstr(source, "/vault.rekey.tmp."))) {
        errno = EIO; return -1;
    }
    const char* fault = __real_getenv("LOGPAS_TEST_CRASH_AT");
    if (fault && std::strcmp(fault, "before-replace") == 0 && std::strstr(source, "/vault.tmp.")) _exit(77);
    const int result = __real_rename(source, destination);
    if (result == 0 && fault && std::strcmp(fault, "after-rekey-backup") == 0 &&
        std::strstr(source, "/vault.rekey.tmp.")) _exit(77);
    if (result == 0 && std::strstr(source, "/vault.tmp.")) replaced = true;
    if (result == 0 && fault && std::strcmp(fault, "after-replace") == 0 && std::strstr(source, "/vault.tmp.")) _exit(77);
    return result;
}
extern "C" int __wrap_fsync(int fd) {
    struct stat st{};
    if (export_fault("flush") && temporary_export(fd)) { errno = EIO; return -1; }
    if ((save_fault("sync-temp") && temporary_vault(fd)) ||
        (save_fault("sync-rekey-temp") && descriptor_contains(fd, "/vault.rekey.tmp."))) { errno = EIO; return -1; }
    if (save_fault("sync-backup") && !replaced && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        errno = EIO; return -1;
    }
    if (__real_getenv("LOGPAS_TEST_SYNC_ERROR") && replaced && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        errno = EIO; return -1;
    }
    const int result = __real_fsync(fd);
    if (result == 0 && temporary_vault(fd)) pause_save("temp-synced");
    return result;
}
extern "C" ssize_t __wrap_write(int fd, const void* data, size_t size) {
    if (export_fault("write") && temporary_export(fd)) { errno = ENOSPC; return -1; }
    if ((save_fault("write-temp") && temporary_vault(fd)) ||
        (save_fault("write-rekey-temp") && descriptor_contains(fd, "/vault.rekey.tmp."))) { errno = ENOSPC; return -1; }
    return __real_write(fd, data, size);
}
extern "C" int __wrap_link(const char* source, const char* destination) {
    if (save_fault("link-backup") && std::strstr(destination, "/vault.bak.tmp")) { errno = EIO; return -1; }
    return __real_link(source, destination);
}
extern "C" int __wrap_close(int fd) {
    const bool fail = (save_fault("close-temp") && temporary_vault(fd)) ||
                      (save_fault("close-rekey-temp") && descriptor_contains(fd, "/vault.rekey.tmp.")) ||
                      (export_fault("close") && temporary_export(fd));
    const int result = __real_close(fd);
    if (fail) { errno = EIO; return -1; }
    return result;
}
extern "C" int __wrap_open(const char* path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args; va_start(args, flags); mode = static_cast<mode_t>(va_arg(args, int)); va_end(args);
    }
    if (__real_getenv("LOGPAS_TEST_READ_ERROR") && std::strstr(path, "/vault.enc") &&
        (flags & O_ACCMODE) == O_RDONLY) { errno = EACCES; return -1; }
    return __real_open(path, flags, mode);
}
extern "C" int __wrap_openat(int directory, const char* path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args; va_start(args, flags); mode = static_cast<mode_t>(va_arg(args, int)); va_end(args);
    }
    if (export_fault("open") && std::strstr(path, "vault.json.tmp.")) { errno = EACCES; return -1; }
    return __real_openat(directory, path, flags, mode);
}
extern "C" int __wrap_renameat(int from_directory, const char* from, int to_directory, const char* to) {
    if (export_fault("replace") && std::strstr(from, "vault.json.tmp.")) { errno = EIO; return -1; }
    return __real_renameat(from_directory, from, to_directory, to);
}
