#include "session.hpp"
#include "io.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <sodium.h>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <limits.h>
#include <thread>
#include <atomic>
#include <memory>
#include <vector>

#ifndef LOGPAS_VERSION
#define LOGPAS_VERSION "unknown"
#endif

namespace {
using Clock = BootClock;
using Fd = OwnedFd;
constexpr std::uint32_t MAGIC = 0x4c505337;
constexpr size_t MAX_JSON = 32 * 1024 * 1024;
void check_peer(int fd) {
    struct ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 || credentials.uid != getuid())
        throw std::runtime_error("session peer belongs to another user");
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
    // An updated client must execute vault operations in its own agent,
    // rather than keep an older service implementation alive indefinitely.
    identity.push_back('\0'); identity += LOGPAS_VERSION;
    unsigned char hash[16];
    crypto_generichash(hash, sizeof(hash), reinterpret_cast<const unsigned char*>(identity.data()), identity.size(), nullptr, 0);
    char hex[33]; sodium_bin2hex(hex, sizeof(hex), hash, sizeof(hash));
    return directory + "/" + hex + "-v7.sock";
}
sockaddr_un address_of(const std::string& path) {
    sockaddr_un address{}; address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) throw std::runtime_error("session socket path is too long");
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    return address;
}
std::string control_path(const std::string& path) {
    return path.substr(0, path.size() - 5) + ".ctl";
}
Fd connect_agent(const std::string& path) {
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0) {
        if (errno == ENOENT) return Fd();
        throw std::runtime_error("cannot inspect session socket");
    }
    if (!S_ISSOCK(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 0077))
        throw std::runtime_error("unsafe session socket");
    Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (fd.get() < 0) throw std::runtime_error("cannot create session socket");
    const auto address = address_of(path);
    if (connect(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        if (errno == ENOENT || errno == ECONNREFUSED) return Fd();
        if (errno != EINPROGRESS) throw std::runtime_error("cannot connect to session agent");
        pollfd event{fd.get(), POLLOUT, 0};
        if (poll(&event, 1, 2000) <= 0) throw std::runtime_error("session connection timed out");
        int error = 0; socklen_t error_size = sizeof(error);
        if (getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &error, &error_size) != 0 || error)
            throw std::runtime_error("session connection failed");
    }
    check_peer(fd.get());
    return fd;
}
Fd start_agent(const std::string& path) {
    Fd start_lock(open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600));
    struct stat st{};
    if (start_lock.get() < 0 || fstat(start_lock.get(), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != getuid() || (st.st_mode & 0077)) throw std::runtime_error("cannot secure session startup lock");
    const auto lock_deadline = Clock::now() + std::chrono::seconds(5);
    while (flock(start_lock.get(), LOCK_EX | LOCK_NB) != 0) {
        check_interruption();
        if ((errno != EWOULDBLOCK && errno != EINTR) || Clock::now() >= lock_deadline)
            throw std::runtime_error("session startup lock is busy");
        poll(nullptr, 0, 20);
    }
    Fd connection = connect_agent(path);
    if (connection.get() >= 0) return connection;
    if (unlink(path.c_str()) != 0 && errno != ENOENT) throw std::runtime_error("cannot remove stale session socket");
    if (unlink(control_path(path).c_str()) != 0 && errno != ENOENT)
        throw std::runtime_error("cannot remove stale lock socket");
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
Fd connection(bool start, bool control = false) {
    const auto path = socket_path();
    if (control) {
        Fd fd = connect_agent(control_path(path));
        if (fd.get() < 0 && connect_agent(path).get() >= 0)
            throw std::runtime_error("lock endpoint is unavailable; session locking was not confirmed");
        return fd;
    }
    Fd fd = connect_agent(path);
    return fd.get() < 0 && start ? start_agent(path) : std::move(fd);
}
void put_field(SocketStream& stream, const char* data, size_t size) {
    stream.put32(static_cast<std::uint32_t>(size)); stream.send(data, size);
}
template<class Buffer> void get_field(SocketStream& stream, Buffer& value, size_t maximum) {
    const size_t size = stream.get32();
    if (size > maximum) throw std::runtime_error("session field exceeds its size limit");
    value.resize(size);
    if (size) stream.receive(value.mutable_data(), size);
}
void get_text(SocketStream& stream, std::string& text, size_t maximum) {
    const size_t size = stream.get32();
    if (size > maximum) throw std::runtime_error("session text exceeds its size limit");
    text.resize(size);
    if (size) stream.receive(&text[0], size);
}
void send_request(int fd, const Request& request) {
    SocketStream stream(fd, 10);
    stream.put32(MAGIC); stream.put32(static_cast<std::uint32_t>(request.command));
    const unsigned flags = (request.authenticated ? 1u : 0u) | (request.inherit_timeout ? 2u : 0u) |
        (request.by_number ? 4u : 0u) | (request.table ? 8u : 0u) |
        (request.keep_login ? 16u : 0u) | (request.keep_password ? 32u : 0u);
    stream.put32(request.timeout); stream.put32(flags); stream.put64(request.ticket);
    put_field(stream, request.site.data(), request.site.size());
    put_field(stream, request.login.data(), request.login.size());
    put_field(stream, request.password.data(), request.password.size());
    put_field(stream, request.new_password.data(), request.new_password.size());
    put_field(stream, request.entry_password.data(), request.entry_password.size());
    put_field(stream, request.json.data(), request.json.size());
    put_field(stream, request.scope.data(), request.scope.size());
    stream.put32(request.columns);
    stream.put64(request.selection);
    stream.send(request.entry_revision.data(), request.entry_revision.size());
}
Request receive_request(int fd, bool lock_only = false) {
    SocketStream stream(fd, 2);
    if (stream.get32() != MAGIC) throw std::runtime_error("unsupported session protocol");
    const auto command = stream.get32();
    if (command < static_cast<unsigned>(Command::Info) || command > static_cast<unsigned>(Command::PurgeBackup))
        throw std::runtime_error("unknown session command");
    if (lock_only && command != static_cast<unsigned>(Command::Lock))
        throw std::runtime_error("control socket only accepts lock requests");
    Request request; request.command = static_cast<Command>(command);
    request.timeout = stream.get32();
    const auto flags = stream.get32();
    if (flags > 63 || request.timeout > 3600) throw std::runtime_error("invalid session options");
    request.authenticated = flags & 1; request.inherit_timeout = flags & 2;
    request.by_number = flags & 4; request.table = flags & 8;
    request.keep_login = flags & 16; request.keep_password = flags & 32;
    request.ticket = stream.get64();
    const bool control = request.command == Command::Info || request.command == Command::Lock || request.command == Command::Forget ||
        request.command == Command::Status || request.command == Command::PublishList;
    get_text(stream, request.site, control ? 0 : 4096);
    get_text(stream, request.login, control ? 0 : 4096);
    get_field(stream, request.password, control ? 0 : Password::MAX_SIZE);
    get_field(stream, request.new_password, control ? 0 : Password::MAX_SIZE);
    get_field(stream, request.entry_password, control ? 0 : Password::MAX_SIZE);
    get_field(stream, request.json, request.command == Command::Import ? MAX_JSON : 0);
    get_text(stream, request.scope, 128);
    request.columns = stream.get32();
    if (request.columns < 20 || request.columns > 240) throw std::runtime_error("invalid table width");
    request.selection = stream.get64();
    stream.receive(request.entry_revision.data(), request.entry_revision.size());
    if (control && request.authenticated) throw std::runtime_error("control requests cannot authenticate");
    return request;
}
void send_response(int fd, const Response& response) {
    SocketStream stream(fd, 5);
    stream.put32(MAGIC); stream.put32(static_cast<std::uint32_t>(response.result));
    stream.put32(response.flags); stream.put64(response.ticket); stream.put64(response.auth_epoch);
    stream.put64(response.selection);
    stream.send(response.entry_revision.data(), response.entry_revision.size());
    const auto message = response.message.substr(0, 4096);
    put_field(stream, message.data(), message.size());
    put_field(stream, response.payload.data(), response.payload.size());
}
Response receive_response(int fd) {
    SocketStream stream(fd, 30);
    if (stream.get32() != MAGIC) throw std::runtime_error("unsupported session response");
    Response response;
    const auto result = stream.get32();
    if (result > static_cast<unsigned>(Result::DurabilityUncertain)) throw std::runtime_error("invalid session result");
    response.result = static_cast<Result>(result); response.flags = stream.get32(); response.ticket = stream.get64();
    response.auth_epoch = stream.get64();
    response.selection = stream.get64();
    stream.receive(response.entry_revision.data(), response.entry_revision.size());
    get_text(stream, response.message, 4096); get_field(stream, response.payload, MAX_JSON);
    return response;
}
struct Worker {
    std::thread thread;
    std::atomic<bool> done{false};
};
struct BackgroundThreads {
    std::atomic<bool>& stopping;
    std::thread expiry, clipboard;
    ~BackgroundThreads() { join(); }
    void join() {
        stopping = true;
        if (expiry.joinable()) expiry.join();
        if (clipboard.joinable()) clipboard.join();
    }
};
}
Response session_request(Request& request, bool start, bool preserve_password) {
    Fd fd = connection(start, request.command == Command::Lock);
    if (fd.get() < 0) return Response{};
    try {
        send_request(fd.get(), request);
        if (!preserve_password) request.password.clear();
        return receive_response(fd.get());
    } catch (const std::exception& error) {
        request.password.clear();
        // Losing the reply cannot prove that the agent did not save. Keep
        // signal exit codes while making the uncertain outcome explicit.
        if (mutates_vault(request.command))
            throw std::runtime_error(std::string("vault operation outcome is unknown; reload the vault before retrying: ") + error.what());
        throw;
    }
}
int run_session_agent(int ready_fd) {
    if (ready_fd < 3) return EXIT_FAILURE;
    DIR* inherited = opendir("/proc/self/fd");
    if (!inherited) return EXIT_FAILURE;
    while (dirent* entry = readdir(inherited)) {
        char* end = nullptr;
        const long fd = std::strtol(entry->d_name, &end, 10);
        if (end && *end == '\0' && fd > 2 && fd != ready_fd && fd != dirfd(inherited)) close(static_cast<int>(fd));
    }
    closedir(inherited);
    Fd ready(ready_fd);
    const auto path = socket_path();
    const auto control = control_path(path);
    const auto address = address_of(path);
    Fd listener(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (listener.get() < 0 || bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) return EXIT_FAILURE;
    struct Cleanup {
        std::string path, control;
        ~Cleanup() { unlink(path.c_str()); unlink(control.c_str()); }
    } cleanup{path, control};
    if (chmod(path.c_str(), 0600) != 0 || listen(listener.get(), 16) != 0) return EXIT_FAILURE;
    Fd control_listener(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    const auto control_address = address_of(control);
    if (control_listener.get() < 0 ||
        bind(control_listener.get(), reinterpret_cast<const sockaddr*>(&control_address), sizeof(control_address)) != 0 ||
        chmod(control.c_str(), 0600) != 0 || listen(control_listener.get(), 16) != 0) return EXIT_FAILURE;
    ClipboardQueue clipboard;
    std::mutex clipboard_mutex;
    VaultService service(clipboard, clipboard_mutex);
    auto execute = [&](Request& request, int fd) {
        auto response = service.execute(request, fd);
        if (request.command == Command::Lock) {
            std::lock_guard<std::mutex> lock(clipboard_mutex);
            if (!clipboard.expire(true)) response.message = clipboard.pending() ?
                "vault locked; clipboard cleanup was not confirmed and will be retried" :
                "vault locked; clipboard cleanup is unconfirmed, clear it manually";
            else response.message = "vault locked";
        }
        return response;
    };
    std::atomic<bool> stopping{false};
    BackgroundThreads timers{stopping, {}, {}};
    timers.expiry = std::thread([&] {
        while (!stopping && !interruption_signal()) {
            service.expire();
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    });
    timers.clipboard = std::thread([&] {
        while (!stopping && !interruption_signal()) {
            { std::lock_guard<std::mutex> lock(clipboard_mutex); clipboard.expire(); }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });
    const char success = '1';
    if (write(ready.get(), &success, 1) != 1) stopping = true;
    ready.reset();
    std::vector<std::unique_ptr<Worker>> workers;
    auto last_activity = Clock::now();
    try {
        while (!stopping && !interruption_signal()) {
            for (auto it = workers.begin(); it != workers.end();) {
                if ((*it)->done) { (*it)->thread.join(); it = workers.erase(it); last_activity = Clock::now(); }
                else ++it;
            }
            bool clipboard_idle = false;
            {
                std::unique_lock<std::mutex> lock(clipboard_mutex, std::try_to_lock);
                clipboard_idle = lock.owns_lock() && clipboard.empty();
            }
            if (workers.empty() && clipboard_idle && service.idle() && Clock::now() - last_activity >= std::chrono::seconds(2)) break;
            pollfd events[] = {{listener.get(), POLLIN, 0}, {control_listener.get(), POLLIN, 0}};
            const int result = poll(events, 2, 100);
            if (result < 0) { if (errno == EINTR) continue; throw std::runtime_error("session accept poll failed"); }
            if (!result) continue;
            // Lock requests never need a slot in the ordinary worker pool.
            // Read only a bounded control frame on this priority endpoint.
            if (events[1].revents & POLLIN) {
                Fd client(accept4(control_listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
                if (client.get() < 0) continue;
                try {
                    check_peer(client.get());
                    auto request = receive_request(client.get(), true);
                    auto response = execute(request, client.get());
                    send_response(client.get(), response);
                } catch (const std::exception& error) {
                    Response response; response.result = Result::Error; response.message = error.what();
                    try { send_response(client.get(), response); } catch (...) {}
                }
                last_activity = Clock::now();
                continue;
            }
            if (!(events[0].revents & POLLIN)) continue;
            Fd client(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
            if (client.get() < 0) continue;
            check_peer(client.get());
            if (workers.size() >= 8) {
                Response busy; busy.result = Result::Error; busy.message = "session agent is busy; retry shortly";
                try { send_response(client.get(), busy); } catch (...) {}
                continue;
            }
            workers.emplace_back(new Worker);
            Worker* worker = workers.back().get();
            worker->thread = std::thread([&, worker, connection = std::move(client)]() mutable {
                try {
                    auto request = receive_request(connection.get());
                    auto response = execute(request, connection.get());
                    send_response(connection.get(), response);
                } catch (const std::exception& error) {
                    Response response; response.result = Result::Error; response.message = error.what();
                    try { send_response(connection.get(), response); } catch (...) {}
                }
                worker->done = true;
            });
        }
    } catch (...) { stopping = true; }
    stopping = true;
    listener.reset();
    control_listener.reset();
    for (auto& worker : workers) if (worker->thread.joinable()) worker->thread.join();
    timers.join();
    service.lock();
    { std::lock_guard<std::mutex> lock(clipboard_mutex); clipboard.expire(true); }
    return EXIT_SUCCESS;
}
