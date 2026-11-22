#include "fs.hpp"
#include "secure_input.hpp"
#include "io.hpp"
#include <chrono>
#include <thread>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sodium.h>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <stdexcept>
#include <memory>

namespace {
constexpr size_t MAX_VAULT_SIZE = 32 * 1024 * 1024;
const char MAGIC[] = "LPASS01";
using FileDescriptor = OwnedFd;
class TemporaryPath {
public:
    explicit TemporaryPath(std::string name) : path(std::move(name)) {}
    TemporaryPath(const TemporaryPath&) = delete;
    TemporaryPath(TemporaryPath&& other) noexcept : path(std::move(other.path)) { other.path.clear(); }
    ~TemporaryPath() { if (!path.empty()) unlink(path.c_str()); }
    std::string path;
};
std::string vault_path(bool backup = false) {
    return storage_dir() + (backup ? "/vault.enc.bak" : "/vault.enc");
}
void check_regular(const struct stat& st) {
    if (!S_ISREG(st.st_mode) || st.st_uid != getuid())
        throw std::runtime_error("vault file must be a regular file owned by the current user");
}
VaultStamp stamp_of(const struct stat& st) {
    const std::uint64_t fields[] = {
        static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino),
        static_cast<std::uint64_t>(st.st_size), static_cast<std::uint64_t>(st.st_mtim.tv_sec),
        static_cast<std::uint64_t>(st.st_mtim.tv_nsec), static_cast<std::uint64_t>(st.st_ctim.tv_sec),
        static_cast<std::uint64_t>(st.st_ctim.tv_nsec)
    };
    VaultStamp stamp{};
    crypto_generichash(stamp.data(), stamp.size(),
        reinterpret_cast<const unsigned char*>(fields), sizeof(fields), nullptr, 0);
    return stamp;
}
void write_all(int fd, const void* data, size_t size) {
    const auto* ptr = static_cast<const unsigned char*>(data);
    while (size) {
        const ssize_t n = write(fd, ptr, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("cannot write vault file");
        ptr += n; size -= static_cast<size_t>(n);
    }
}
void read_exact(int fd, void* data, size_t size) {
    auto* ptr = static_cast<unsigned char*>(data);
    while (size) {
        const ssize_t n = read(fd, ptr, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("truncated or unreadable vault file");
        ptr += n; size -= static_cast<size_t>(n);
    }
}
void sync_directory() {
    FileDescriptor fd(open(storage_dir().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (fd.get() < 0 || fsync(fd.get()) != 0)
        throw std::runtime_error("cannot sync vault directory");
}
}
std::string storage_dir() {
    const char* user_dir = std::getenv("HOME");
    if (!user_dir || !*user_dir) throw std::runtime_error("HOME environment variable is not set");
    return std::string(user_dir) + "/.logpas";
}
void ensure_storage() {
    const std::string dir = storage_dir();
    if (mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
        throw std::runtime_error("cannot create vault directory");
    FileDescriptor fd(open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat st{};
    if (fd.get() < 0 || fstat(fd.get(), &st) != 0 || st.st_uid != getuid())
        throw std::runtime_error("vault directory must be owned by the current user and not a symlink");
    if (fchmod(fd.get(), 0700) != 0) throw std::runtime_error("cannot secure vault directory");
}
bool vault_exists(bool backup) {
    struct stat st{};
    if (lstat(vault_path(backup).c_str(), &st) == 0) { check_regular(st); return true; }
    if (errno == ENOENT) return false;
    throw std::runtime_error("cannot inspect vault file");
}
VaultStamp current_vault_stamp(bool backup) {
    struct stat st{};
    if (lstat(vault_path(backup).c_str(), &st) != 0) throw std::runtime_error("cannot stat vault file");
    check_regular(st);
    return stamp_of(st);
}
VaultLock::VaultLock(bool exclusive, int client_fd) {
    ensure_storage();
    fd_ = open((storage_dir() + "/vault.lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    struct stat st{};
    if (fd_ < 0 || fstat(fd_, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid()) {
        if (fd_ >= 0) close(fd_);
        fd_ = -1;
        throw std::runtime_error("cannot open vault lock");
    }
    const auto deadline = BootClock::now() + std::chrono::seconds(5);
    try {
        for (;;) {
            check_client_connected(client_fd);
            if (flock(fd_, (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB) == 0) break;
            if ((errno != EWOULDBLOCK && errno != EINTR) || interruption_signal() ||
                BootClock::now() >= deadline)
                throw std::runtime_error("vault is busy or lock acquisition was interrupted");
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    } catch (...) { close(fd_); fd_ = -1; throw; }
}
VaultLock::~VaultLock() { if (fd_ >= 0) close(fd_); }
std::vector<unsigned char> make_salt() {
    std::vector<unsigned char> salt(16);
    randombytes_buf(salt.data(), salt.size());
    return salt;
}
static bool read_vault(VaultData& data, bool backup) {
    FileDescriptor fd(open(vault_path(backup).c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    if (fd.get() < 0) {
        if (errno == ENOENT) return false;
        throw std::runtime_error("cannot open vault file");
    }
    struct stat st{};
    if (fstat(fd.get(), &st) != 0) throw std::runtime_error("cannot stat vault file");
    check_regular(st);
    if (st.st_size < 51 || st.st_size > static_cast<off_t>(MAX_VAULT_SIZE))
        throw std::runtime_error("invalid vault size");
    char magic[7]; read_exact(fd.get(), magic, sizeof(magic));
    if (std::memcmp(magic, MAGIC, sizeof(magic)) != 0) throw std::runtime_error("invalid vault format");
    data.salt.resize(16); data.nonce.resize(12); data.tag.resize(16);
    data.cipher.resize(static_cast<size_t>(st.st_size) - 51);
    read_exact(fd.get(), data.salt.data(), data.salt.size());
    read_exact(fd.get(), data.nonce.data(), data.nonce.size());
    read_exact(fd.get(), data.tag.data(), data.tag.size());
    read_exact(fd.get(), data.cipher.data(), data.cipher.size());
    data.stamp = stamp_of(st);
    return true;
}
// Called only under an exclusive transaction after service authorization.
// Live writers use the same lock, so these reserved names belong to abandoned
// writes. Remove directory entries, never follow links or recurse into folders.
static void remove_abandoned_stages() {
    DIR* raw = opendir(storage_dir().c_str());
    if (!raw) throw std::runtime_error("cannot inspect abandoned vault files");
    std::unique_ptr<DIR, int(*)(DIR*)> directory(raw, closedir);
    for (;;) {
        errno = 0;
        dirent* entry = readdir(directory.get());
        if (!entry) {
            if (errno) throw std::runtime_error("cannot read abandoned vault directory");
            break;
        }
        const std::string name = entry->d_name;
        const auto generated_name = [&](const char* prefix) {
            const size_t size = std::strlen(prefix);
            return name.size() == size + 6 && name.compare(0, size, prefix) == 0 &&
                name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", size) == std::string::npos;
        };
        if (name != "vault.bak.tmp" && !generated_name("vault.tmp.") && !generated_name("vault.rekey.tmp.")) continue;
        struct stat st{};
        if (fstatat(dirfd(directory.get()), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            throw std::runtime_error("cannot inspect abandoned vault file");
        }
        if (!S_ISREG(st.st_mode) || st.st_uid != getuid())
            throw std::runtime_error("unsafe abandoned vault file");
        if (unlinkat(dirfd(directory.get()), name.c_str(), 0) != 0 && errno != ENOENT)
            throw std::runtime_error("cannot remove abandoned vault file");
    }
}
static TemporaryPath stage_vault(const VaultData& data, const char* prefix) {
    if (data.salt.size() != 16 || data.nonce.size() != 12 || data.tag.size() != 16 ||
        data.cipher.size() > MAX_VAULT_SIZE - 51) throw std::runtime_error("invalid vault data size");
    std::string pattern = storage_dir() + "/" + prefix + "XXXXXX";
    std::vector<char> name(pattern.begin(), pattern.end()); name.push_back('\0');
    FileDescriptor fd(mkstemp(name.data()));
    if (fd.get() < 0) throw std::runtime_error("cannot create temporary vault");
    TemporaryPath temporary(name.data());
    if (fcntl(fd.get(), F_SETFD, FD_CLOEXEC) != 0 || fchmod(fd.get(), 0600) != 0)
        throw std::runtime_error("cannot secure temporary vault");
    write_all(fd.get(), MAGIC, 7);
    write_all(fd.get(), data.salt.data(), data.salt.size());
    write_all(fd.get(), data.nonce.data(), data.nonce.size());
    write_all(fd.get(), data.tag.data(), data.tag.size());
    write_all(fd.get(), data.cipher.data(), data.cipher.size());
    if (fsync(fd.get()) != 0) throw std::runtime_error("cannot sync temporary vault");
    fd.finish();
    return temporary;
}
static SaveResult write_vault(const VaultData& data, bool keep_backup, int client_fd,
                              const VaultData* replacement_backup) {
    remove_abandoned_stages();
    auto temporary = stage_vault(data, "vault.tmp.");
    std::unique_ptr<TemporaryPath> rekeyed;
    if (replacement_backup)
        rekeyed.reset(new TemporaryPath(stage_vault(*replacement_backup, "vault.rekey.tmp.")));
    // Cancellation is still safe here: only a temporary encrypted file was
    // written. Once backup/replacement starts, finish the atomic transaction.
    check_client_connected(client_fd);
    if (keep_backup && vault_exists()) {
        // Preserve the old inode while vault.enc remains available. Each
        // rename is atomic, and the backup is durable before replacing it.
        TemporaryPath backup(storage_dir() + "/vault.bak.tmp");
        if (unlink(backup.path.c_str()) != 0 && errno != ENOENT)
            throw std::runtime_error("cannot remove stale backup link");
        if (rekeyed) {
            if (rename(rekeyed->path.c_str(), vault_path(true).c_str()) != 0)
                throw std::runtime_error("cannot replace re-encrypted backup");
        } else if (link(vault_path().c_str(), backup.path.c_str()) != 0 ||
                   rename(backup.path.c_str(), vault_path(true).c_str()) != 0)
                throw std::runtime_error("cannot back up vault");
        sync_directory();
    }
    if (rename(temporary.path.c_str(), vault_path().c_str()) != 0)
        throw std::runtime_error("cannot replace vault");
    try { sync_directory(); }
    catch (...) { return SaveResult::DurabilityUncertain; }
    return SaveResult::Durable;
}
VaultTransaction::VaultTransaction(bool exclusive, bool backup, int client_fd)
    : lock_(exclusive, client_fd), client_fd_(client_fd), exclusive_(exclusive), exists_(false) {
    check_client_connected(client_fd_);
    exists_ = read_vault(data_, backup);
}
SaveResult VaultTransaction::save(VaultData& data, bool keep_backup, const VaultData* replacement_backup) {
    if (!exclusive_) throw std::logic_error("cannot write a read-only vault transaction");
    check_client_connected(client_fd_);
    const auto result = write_vault(data, keep_backup, client_fd_, replacement_backup);
    exists_ = true;
    try { data.stamp = current_vault_stamp(); }
    catch (...) { return SaveResult::DurabilityUncertain; }
    return result;
}
SaveResult VaultTransaction::purge_backup() {
    if (!exclusive_) throw std::logic_error("cannot remove a backup in a read-only transaction");
    check_client_connected(client_fd_);
    if (!vault_exists(true)) throw std::runtime_error("backup not found");
    remove_abandoned_stages();
    if (unlink(vault_path(true).c_str()) != 0) throw std::runtime_error("cannot remove backup");
    try { sync_directory(); }
    catch (...) { return SaveResult::DurabilityUncertain; }
    return SaveResult::Durable;
}
void remove_legacy_key_cache() {
    DIR* dir = opendir(storage_dir().c_str());
    if (!dir) throw std::runtime_error("cannot inspect legacy key cache");
    bool ok = true;
    while (dirent* entry = readdir(dir)) {
        const std::string name = entry->d_name;
        if (name == "clipboard.key" || name.compare(0, 18, "clipboard.key.tmp.") == 0)
            if (unlinkat(dirfd(dir), name.c_str(), 0) != 0 && errno != ENOENT) ok = false;
    }
    closedir(dir);
    if (!ok) throw std::runtime_error("cannot remove legacy key cache");
}
