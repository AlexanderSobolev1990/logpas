#include "session.hpp"
#include "clipboard.hpp"
#include "secure_input.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sodium.h>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <chrono>
#include <stdexcept>
#include <limits.h>
#include <dirent.h>

namespace {
using Clock = std::chrono::steady_clock;
constexpr std::uint32_t MAGIC = 0x4c505332;
enum Operation : std::uint32_t { Get = 1, Store, Lock, Copy, Forget };
struct Header { std::uint32_t magic, operation, size, seconds; };
class Fd {
public:
    explicit Fd(int value = -1) : fd_(value) {}
    ~Fd() { if (fd_ >= 0) close(fd_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) { if (fd_ >= 0) close(fd_); fd_ = other.fd_; other.fd_ = -1; }
        return *this;
    }
    int get() const { return fd_; }
private:
    int fd_;
};
void transfer(int fd, void* data, size_t size, bool sending) {
    auto* bytes = static_cast<unsigned char*>(data);
    while (size) {
        check_interruption();
        const ssize_t n = sending ? send(fd, bytes, size, MSG_NOSIGNAL) : recv(fd, bytes, size, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("session agent connection failed");
        bytes += n; size -= static_cast<size_t>(n);
    }
}
void send_data(int fd, const void* data, size_t size) { transfer(fd, const_cast<void*>(data), size, true); }
void receive_data(int fd, void* data, size_t size) { transfer(fd, data, size, false); }
void set_socket_timeout(int fd, int seconds) {
    timeval timeout{seconds, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
        throw std::runtime_error("cannot set session socket timeout");
}
void check_peer(int fd) {
    struct ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
        credentials.uid != getuid()) throw std::runtime_error("session peer belongs to another user");
}
void private_directory(const std::string& path) {
    if (mkdir(path.c_str(), 0700) != 0 && errno != EEXIST)
        throw std::runtime_error("cannot create session runtime directory");
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() ||
        (st.st_mode & 0077)) throw std::runtime_error("session runtime directory must be private and owned by the current user");
}
std::string socket_path() {
    const char* runtime = std::getenv("XDG_RUNTIME_DIR");
    std::string directory;
    if (runtime && *runtime) {
        struct stat st{};
        if (lstat(runtime, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 0077))
            throw std::runtime_error("XDG_RUNTIME_DIR must be a private directory owned by the current user");
        directory = std::string(runtime) + "/logpas";
    } else directory = "/tmp/logpas-" + std::to_string(getuid());
    private_directory(directory);
    char resolved[PATH_MAX];
    if (!realpath(storage_dir().c_str(), resolved)) throw std::runtime_error("cannot resolve vault directory");
    std::string identity = resolved;
    for (const char* name : {"DISPLAY", "WAYLAND_DISPLAY", "XDG_SESSION_ID"}) {
        identity.push_back('\0');
        const char* value = std::getenv(name);
        if (value) identity += value;
    }
    unsigned char hash[16];
    crypto_generichash(hash, sizeof(hash), reinterpret_cast<const unsigned char*>(identity.data()), identity.size(), nullptr, 0);
    char hex[33]; sodium_bin2hex(hex, sizeof(hex), hash, sizeof(hash));
    return directory + "/" + hex + ".sock";
}
sockaddr_un address_of(const std::string& path) {
    sockaddr_un address{}; address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) throw std::runtime_error("session socket path is too long");
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    return address;
}
Fd connect_agent(const std::string& path) {
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0) {
        if (errno == ENOENT) return Fd();
        throw std::runtime_error("cannot inspect session socket");
    }
    if (!S_ISSOCK(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 0077))
        throw std::runtime_error("unsafe session socket");
    Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (fd.get() < 0) throw std::runtime_error("cannot create session socket");
    const auto address = address_of(path);
    if (connect(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        if (errno == ENOENT || errno == ECONNREFUSED) return Fd();
        throw std::runtime_error("cannot connect to session agent");
    }
    check_peer(fd.get()); set_socket_timeout(fd.get(), 10);
    return fd;
}
Fd start_agent(const std::string& path) {
    Fd start_lock(open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600));
    struct stat st{};
    if (start_lock.get() < 0 || fstat(start_lock.get(), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != getuid() || (st.st_mode & 0077)) throw std::runtime_error("cannot secure session startup lock");
    if (flock(start_lock.get(), LOCK_EX) != 0) throw std::runtime_error("cannot lock session startup");
    Fd connection = connect_agent(path);
    if (connection.get() >= 0) return connection;
    if (unlink(path.c_str()) != 0 && errno != ENOENT) throw std::runtime_error("cannot remove stale session socket");
    int ready[2];
    if (pipe(ready) != 0) throw std::runtime_error("cannot create session startup pipe");
    Fd reader(ready[0]);
    Fd writer(ready[1]);
    const pid_t child = fork();
    if (child < 0) throw std::runtime_error("cannot start session agent");
    if (child == 0) {
        close(ready[0]);
        if (setsid() < 0) _exit(1);
        const pid_t daemon = fork();
        if (daemon < 0) _exit(1);
        if (daemon > 0) _exit(0);
        umask(0077);
        if (chdir("/") != 0) _exit(1);
        const int null_fd = open("/dev/null", O_RDWR);
        if (null_fd < 0) _exit(1);
        for (int fd = 0; fd < 3; ++fd) if (dup2(null_fd, fd) < 0) _exit(1);
        if (null_fd > 2) close(null_fd);
        const std::string descriptor = std::to_string(ready[1]);
        // exec discards the client's address space, including any secrets
        // present when a new agent is needed after an expired session.
        execl("/proc/self/exe", "logpas", "--internal-agent", descriptor.c_str(), static_cast<char*>(nullptr));
        _exit(1);
    }
    writer = Fd();
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) { check_interruption(); continue; }
        throw std::runtime_error("cannot wait for session startup");
    }
    pollfd poller{reader.get(), POLLIN, 0};
    if (poll(&poller, 1, 5000) <= 0) throw std::runtime_error("session agent startup timed out");
    char result = 0;
    if (read(reader.get(), &result, 1) != 1 || result != '1') throw std::runtime_error("session agent could not start");
    connection = connect_agent(path);
    if (connection.get() < 0) throw std::runtime_error("session agent did not create its socket");
    return connection;
}
Fd connection(bool start) {
    const auto path = socket_path();
    Fd fd = connect_agent(path);
    return fd.get() < 0 && start ? start_agent(path) : std::move(fd);
}
void request(int fd, Operation op, std::uint32_t size, unsigned seconds = 0) {
    const Header header{MAGIC, op, size, seconds}; send_data(fd, &header, sizeof(header));
}
void reply(int fd, std::uint32_t status, const std::string& error = "") {
    const std::uint32_t fields[] = {status, static_cast<std::uint32_t>(error.size())};
    send_data(fd, fields, sizeof(fields)); send_data(fd, error.data(), error.size());
}
std::uint32_t response(int fd) {
    std::uint32_t fields[2]; receive_data(fd, fields, sizeof(fields));
    if (fields[0] > 2 || fields[1] > 4096) throw std::runtime_error("invalid session agent response");
    std::string error(fields[1], '\0');
    if (!error.empty()) receive_data(fd, &error[0], error.size());
    if (fields[0] == 2) throw std::runtime_error(error.empty() ? "session agent request failed" : error);
    return fields[0];
}
}

bool session_get_key(const VaultStamp& stamp, SecureKey& key, std::uint64_t& generation) {
    Fd fd = connection(false);
    if (fd.get() < 0) return false;
    request(fd.get(), Get, stamp.size()); send_data(fd.get(), stamp.data(), stamp.size());
    if (response(fd.get()) != 0) return false;
    receive_data(fd.get(), &generation, sizeof(generation));
    key.allocate(); receive_data(fd.get(), key.data(), key.size());
    return true;
}
void session_store_key(const VaultStamp& stamp, const SecureKey& key, unsigned seconds,
                       std::uint64_t generation) {
    if (!key || seconds == 0 || seconds > 3600) throw std::runtime_error("invalid session key or timeout");
    Fd fd = connection(true);
    request(fd.get(), Store, stamp.size() + key.size() + sizeof(generation), seconds);
    send_data(fd.get(), &generation, sizeof(generation));
    send_data(fd.get(), stamp.data(), stamp.size()); send_data(fd.get(), key.data(), key.size());
    response(fd.get());
}
void session_lock() {
    Fd fd = connection(false);
    if (fd.get() < 0) return;
    request(fd.get(), Lock, 0); response(fd.get());
}
void session_forget_key() {
    Fd fd = connection(false);
    if (fd.get() < 0) return;
    request(fd.get(), Forget, 0); response(fd.get());
}
void session_copy(const std::string& value) {
    if (value.empty() || value.size() > 65536) throw std::runtime_error("clipboard value size must be between 1 and 65536 bytes");
    Fd fd = connection(true);
    request(fd.get(), Copy, static_cast<std::uint32_t>(value.size()));
    send_data(fd.get(), value.data(), value.size()); response(fd.get());
}
int run_session_agent(int ready_fd) {
    if (ready_fd < 3) return EXIT_FAILURE;
    // Do not retain file descriptors inherited from a client or its shell.
    DIR* inherited = opendir("/proc/self/fd");
    if (!inherited) return EXIT_FAILURE;
    while (dirent* entry = readdir(inherited)) {
        char* end = nullptr;
        const long fd = std::strtol(entry->d_name, &end, 10);
        if (end && *end == '\0' && fd > 2 && fd != ready_fd && fd != dirfd(inherited))
            close(static_cast<int>(fd));
    }
    closedir(inherited);
    Fd ready(ready_fd);
    const auto path = socket_path();
    const auto address = address_of(path);
    Fd listener(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (listener.get() < 0 || bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
        return EXIT_FAILURE;
    struct SocketCleanup { std::string path; ~SocketCleanup() { unlink(path.c_str()); } } cleanup{path};
    if (chmod(path.c_str(), 0600) != 0 || listen(listener.get(), 16) != 0) return EXIT_FAILURE;
    const char success = '1';
    if (write(ready.get(), &success, 1) != 1) return EXIT_FAILURE;
    ready = Fd();
    SecureKey key;
    VaultStamp stamp{};
    std::uint64_t generation = 0;
    do { randombytes_buf(&generation, sizeof(generation)); } while (!generation);
    ClipboardQueue clipboard;
    auto deadline = Clock::now();
    auto last_request = Clock::now();
    while (!interruption_signal()) {
        const auto now = Clock::now();
        if (key) {
            bool valid = now < deadline;
            try { valid = valid && current_vault_stamp() == stamp; } catch (...) { valid = false; }
            if (!valid) key.reset();
        }
        clipboard.expire();
        if (!key && clipboard.empty() && now - last_request >= std::chrono::seconds(2)) break;
        pollfd poller{listener.get(), POLLIN, 0};
        const int result = poll(&poller, 1, 100);
        if (result < 0) { if (errno == EINTR) continue; break; }
        if (result == 0) continue;
        Fd client(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
        if (client.get() < 0) continue;
        try {
            check_peer(client.get()); set_socket_timeout(client.get(), 2);
            Header header{}; receive_data(client.get(), &header, sizeof(header));
            if (header.magic != MAGIC) throw std::runtime_error("invalid session protocol");
            if (header.operation == Get && header.size == stamp.size()) {
                VaultStamp requested{}; receive_data(client.get(), requested.data(), requested.size());
                // Recheck after receiving: an idle or slow client must not
                // obtain a key whose deadline passed during its request.
                if (key && (Clock::now() >= deadline || requested != stamp || current_vault_stamp() != stamp)) key.reset();
                reply(client.get(), key ? 0 : 1);
                if (key) {
                    send_data(client.get(), &generation, sizeof(generation));
                    send_data(client.get(), key.data(), key.size());
                }
            } else if (header.operation == Store && header.size == stamp.size() + 32 + sizeof(generation) && header.seconds > 0 && header.seconds <= 3600) {
                std::uint64_t previous_generation = 0;
                receive_data(client.get(), &previous_generation, sizeof(previous_generation));
                VaultStamp incoming{}; receive_data(client.get(), incoming.data(), incoming.size());
                SecureKey replacement; replacement.allocate();
                receive_data(client.get(), replacement.data(), replacement.size());
                if (previous_generation && previous_generation != generation)
                    throw std::runtime_error("session was locked while the command was running");
                if (incoming != current_vault_stamp()) throw std::runtime_error("vault changed before caching the key");
                key = std::move(replacement); stamp = incoming;
                deadline = Clock::now() + std::chrono::seconds(header.seconds);
                reply(client.get(), 0);
            } else if (header.operation == Lock && header.size == 0) {
                key.reset();
                do { randombytes_buf(&generation, sizeof(generation)); } while (!generation);
                clipboard.expire(true); reply(client.get(), 0);
            } else if (header.operation == Forget && header.size == 0) {
                key.reset();
                do { randombytes_buf(&generation, sizeof(generation)); } while (!generation);
                reply(client.get(), 0);
            } else if (header.operation == Copy && header.size > 0 && header.size <= 65536) {
                std::string value(header.size, '\0'); SecureStringGuard guard(value);
                receive_data(client.get(), &value[0], value.size());
                clipboard.copy(value); reply(client.get(), 0);
            } else throw std::runtime_error("invalid session request");
            last_request = Clock::now();
        } catch (const std::exception& e) {
            try { reply(client.get(), 2, std::string(e.what()).substr(0, 4096)); } catch (...) {}
        }
    }
    key.reset();
    clipboard.expire(true);
    return EXIT_SUCCESS;
}
