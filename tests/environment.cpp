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
extern "C" char* __real_getenv(const char*);
extern "C" int __real_rename(const char*, const char*);
extern "C" int __real_open(const char*, int, ...);
extern "C" int __real_fsync(int);
static std::atomic<bool> replaced{false};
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
    const char* fault = __real_getenv("LOGPAS_TEST_CRASH_AT");
    if (fault && std::strcmp(fault, "before-replace") == 0 && std::strstr(source, "/vault.tmp.")) _exit(77);
    const int result = __real_rename(source, destination);
    if (result == 0 && std::strstr(source, "/vault.tmp.")) replaced = true;
    if (result == 0 && fault && std::strcmp(fault, "after-replace") == 0 && std::strstr(source, "/vault.tmp.")) _exit(77);
    return result;
}
extern "C" int __wrap_fsync(int fd) {
    struct stat st{};
    if (__real_getenv("LOGPAS_TEST_SYNC_ERROR") && replaced && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        errno = EIO; return -1;
    }
    return __real_fsync(fd);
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
