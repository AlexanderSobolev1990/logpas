#include "clipboard.hpp"
#include "secure_input.hpp"
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <cerrno>
#include <cstdlib>
#include <stdexcept>
#include <vector>

namespace {
bool env_is_set(const char* name) {
    const char* value = std::getenv(name);
    return value && *value;
}
bool command_available(const std::string& command) {
    const char* path = std::getenv("PATH");
    const std::string search = path ? path : "/usr/bin:/bin";
    size_t begin = 0;
    for (;;) {
        const auto end = search.find(':', begin);
        const auto directory = search.substr(begin, end == std::string::npos ? end : end - begin);
        const auto candidate = (directory.empty() ? "." : directory) + "/" + command;
        if (access(candidate.c_str(), X_OK) == 0) return true;
        if (end == std::string::npos) return false;
        begin = end + 1;
    }
}
bool select_backend(ClipboardBackend& backend) {
    const bool wayland = command_available("wl-copy") && command_available("wl-paste");
    const bool xclip = command_available("xclip");
    const bool xsel = command_available("xsel");
    if (env_is_set("WAYLAND_DISPLAY") && wayland) backend = ClipboardBackend::Wayland;
    else if (env_is_set("DISPLAY") && xclip) backend = ClipboardBackend::Xclip;
    else if (env_is_set("DISPLAY") && xsel) backend = ClipboardBackend::Xsel;
    else if (wayland) backend = ClipboardBackend::Wayland;
    else if (xclip) backend = ClipboardBackend::Xclip;
    else if (xsel) backend = ClipboardBackend::Xsel;
    else return false;
    return true;
}
std::vector<std::string> command_for(ClipboardBackend backend, bool primary, bool writing) {
    if (backend == ClipboardBackend::Wayland) {
        std::vector<std::string> args{writing ? "wl-copy" : "wl-paste"};
        if (primary) args.push_back("--primary");
        if (writing) { args.push_back("--type"); args.push_back("text/plain"); }
        else args.push_back("--no-newline");
        return args;
    }
    if (backend == ClipboardBackend::Xsel)
        return {"xsel", primary ? "--primary" : "--clipboard", writing ? "--input" : "--output"};
    if (writing) return {"xclip", "-selection", primary ? "primary" : "clipboard"};
    return {"xclip", "-o", "-selection", primary ? "primary" : "clipboard"};
}
class Descriptor {
public:
    explicit Descriptor(int fd) : fd_(fd) {}
    ~Descriptor() { close_now(); }
    int get() const { return fd_; }
    void close_now() { if (fd_ >= 0) close(fd_); fd_ = -1; }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
private:
    int fd_;
};
class Child {
public:
    explicit Child(pid_t pid) : pid_(pid) {}
    ~Child() {
        if (pid_ > 0) {
            kill(-pid_, SIGKILL); kill(pid_, SIGKILL);
            while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
        }
    }
    bool finished(int& status) {
        const pid_t result = waitpid(pid_, &status, WNOHANG);
        if (result == pid_) { pid_ = -1; return true; }
        return false;
    }
private:
    pid_t pid_;
};
// A hung clipboard owner/helper must not block the agent's key expiration.
// Secrets travel through stdin rather than shell text or process arguments.
bool run_command(const std::vector<std::string>& args, bool writing,
                 const std::string& input, std::string& output, bool finishing = false) {
    int descriptors[2];
    if (pipe2(descriptors, O_CLOEXEC) != 0) return false;
    Descriptor reader(descriptors[0]), writer(descriptors[1]);
    std::vector<char*> argv;
    for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    const pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        if (setpgid(0, 0) != 0) _exit(1);
        const int null_fd = open("/dev/null", O_RDWR);
        if (null_fd < 0 || dup2(writing ? reader.get() : null_fd, STDIN_FILENO) < 0 ||
            dup2(writing ? null_fd : writer.get(), STDOUT_FILENO) < 0) _exit(1);
        reader.close_now(); writer.close_now();
        if (null_fd > 2) close(null_fd);
        execvp(argv[0], argv.data());
        _exit(127);
    }
    Child child(pid);
    // The child also establishes its group; this covers the scheduling race.
    setpgid(pid, pid);
    if (writing) reader.close_now(); else writer.close_now();
    Descriptor& pipe = writing ? writer : reader;
    const int flags = fcntl(pipe.get(), F_GETFL);
    if (flags < 0 || fcntl(pipe.get(), F_SETFL, flags | O_NONBLOCK) != 0) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    size_t offset = 0;
    bool transferred = false, exited = false;
    int status = 0;
    while (!exited || !transferred) {
        if ((!finishing && interruption_signal()) || std::chrono::steady_clock::now() >= deadline) return false;
        if (!exited) exited = child.finished(status);
        if (writing && offset == input.size()) { pipe.close_now(); transferred = true; }
        if (transferred) { if (!exited) poll(nullptr, 0, 10); continue; }
        pollfd event{pipe.get(), static_cast<short>(writing ? POLLOUT : POLLIN), 0};
        const int ready = poll(&event, 1, 20);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0 || (ready > 0 && (event.revents & (POLLERR | POLLNVAL)))) return false;
        if (ready == 0) continue;
        if (writing) {
            const ssize_t n = write(pipe.get(), input.data() + offset, input.size() - offset);
            if (n > 0) offset += static_cast<size_t>(n);
            else if (n < 0 && errno != EAGAIN && errno != EINTR) return false;
        } else {
            char bytes[1024];
            const ssize_t n = read(pipe.get(), bytes, sizeof(bytes));
            if (n > 0) {
                if (output.size() + static_cast<size_t>(n) > 65536) { sodium_memzero(bytes, sizeof(bytes)); return false; }
                output.append(bytes, static_cast<size_t>(n));
            } else if (n == 0) { pipe.close_now(); transferred = true; }
            else if (errno != EAGAIN && errno != EINTR) { sodium_memzero(bytes, sizeof(bytes)); return false; }
            sodium_memzero(bytes, sizeof(bytes));
        }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
bool write_selection(ClipboardBackend backend, bool primary, const std::string& value, bool finishing = false) {
    std::string unused;
    return run_command(command_for(backend, primary, true), true, value, unused, finishing);
}
bool read_selection(ClipboardBackend backend, bool primary, std::string& value, bool finishing) {
    return run_command(command_for(backend, primary, false), false, "", value, finishing);
}
}
void ClipboardQueue::copy(const std::string& value) {
    ClipboardBackend backend;
    if (!select_backend(backend)) throw std::runtime_error("clipboard backend not found: install xclip, xsel or wl-clipboard");
    if (!write_selection(backend, false, value)) throw std::runtime_error("cannot write to clipboard (helper failed or timed out)");
    schedule(backend, false, value);
    if (write_selection(backend, true, value)) schedule(backend, true, value);
}
void ClipboardQueue::schedule(ClipboardBackend backend, bool primary, const std::string& value) {
    for (auto it = jobs_.begin(); it != jobs_.end();) {
        if (it->backend == backend && it->primary == primary) it = jobs_.erase(it);
        else ++it;
    }
    jobs_.emplace_back(backend, primary, value);
}
void ClipboardQueue::expire(bool force) {
    const auto now = std::chrono::steady_clock::now();
    for (auto it = jobs_.begin(); it != jobs_.end();) {
        if (!force && now < it->deadline) { ++it; continue; }
        std::string current;
        SecureStringGuard guard(current);
        if (read_selection(it->backend, it->primary, current, force) && current == it->value)
            write_selection(it->backend, it->primary, "", force);
        it = jobs_.erase(it);
    }
}
