#include "clipboard.hpp"
#include "secure_input.hpp"
#include "io.hpp"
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
#include <spawn.h>
#include <algorithm>
extern char** environ;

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
bool select_backend(ClipboardBackend& backend, WaylandClipboard& native) {
    const bool wayland = (env_is_set("WAYLAND_DISPLAY") ||
        (!env_is_set("DISPLAY") && env_is_set("XDG_RUNTIME_DIR"))) && native.available();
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
    if (backend == ClipboardBackend::Wayland) throw std::logic_error("Wayland clipboard uses the native backend");
    if (backend == ClipboardBackend::Xsel)
        return {"xsel", primary ? "--primary" : "--clipboard", writing ? "--input" : "--output"};
    if (writing) return {"xclip", "-selection", primary ? "primary" : "clipboard"};
    return {"xclip", "-o", "-selection", primary ? "primary" : "clipboard"};
}
using Descriptor = OwnedFd;
class Child {
public:
    explicit Child(pid_t pid) : pid_(pid) {}
    ~Child() {
        if (group_ > 0) kill(-group_, SIGKILL);
        if (pid_ > 0) {
            kill(pid_, SIGKILL);
            while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
        }
    }
    bool finished(int& status) {
        const pid_t result = waitpid(pid_, &status, WNOHANG);
        if (result == pid_) { pid_ = -1; return true; }
        return false;
    }
    void release() { group_ = -1; }
private:
    pid_t pid_;
    pid_t group_ = pid_;
};
// A hung clipboard owner/helper must not block the agent's key expiration.
// Secrets travel through stdin rather than shell text or process arguments.
bool run_command(const std::vector<std::string>& args, bool writing,
                 SecretView input, SecretBytes& output, bool finishing = false,
                 BootClock::time_point budget = BootClock::time_point::max()) {
    int descriptors[2];
    if (pipe2(descriptors, O_CLOEXEC) != 0) return false;
    Descriptor reader(descriptors[0]), writer(descriptors[1]);
    std::vector<char*> argv;
    for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    OwnedFd null_fd(open("/dev/null", O_RDWR | O_CLOEXEC));
    if (null_fd.get() < 0) return false;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    if (posix_spawn_file_actions_init(&actions) != 0) return false;
    if (posix_spawnattr_init(&attributes) != 0) { posix_spawn_file_actions_destroy(&actions); return false; }
    int error = posix_spawn_file_actions_adddup2(&actions, writing ? reader.get() : null_fd.get(), STDIN_FILENO);
    if (!error) error = posix_spawn_file_actions_adddup2(&actions, writing ? null_fd.get() : writer.get(), STDOUT_FILENO);
    if (!error) error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
    if (!error) error = posix_spawnattr_setpgroup(&attributes, 0);
    pid_t pid = -1;
    if (!error) error = posix_spawnp(&pid, argv[0], &actions, &attributes, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    if (error) return false;
    Child child(pid);
    if (writing) reader.reset(); else writer.reset();
    Descriptor& pipe = writing ? writer : reader;
    const int flags = fcntl(pipe.get(), F_GETFL);
    if (flags < 0 || fcntl(pipe.get(), F_SETFL, flags | O_NONBLOCK) != 0) return false;
    const auto deadline = std::min(BootClock::now() + std::chrono::seconds(2), budget);
    size_t offset = 0;
    bool transferred = false, exited = false;
    int status = 0;
    while (!exited || !transferred) {
        if ((!finishing && interruption_signal()) || BootClock::now() >= deadline) return false;
        if (!exited) exited = child.finished(status);
        if (writing && offset == input.size()) { pipe.reset(); transferred = true; }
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
            } else if (n == 0) { pipe.reset(); transferred = true; }
            else if (errno != EAGAIN && errno != EINTR) { sodium_memzero(bytes, sizeof(bytes)); return false; }
            sodium_memzero(bytes, sizeof(bytes));
        }
    }
    const bool success = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (success) child.release(); // X11 helpers may intentionally leave an owner process.
    return success;
}
bool write_selection(WaylandClipboard& native, ClipboardBackend backend, bool primary, SecretView value, bool finishing = false,
                     BootClock::time_point budget = BootClock::time_point::max()) {
    if (backend == ClipboardBackend::Wayland) return native.write(primary, value, finishing, budget);
    SecretBytes unused;
    return run_command(command_for(backend, primary, true), true, value, unused, finishing, budget);
}
bool read_selection(WaylandClipboard& native, ClipboardBackend backend, bool primary, SecretBytes& value, bool finishing,
                    BootClock::time_point budget = BootClock::time_point::max()) {
    if (backend == ClipboardBackend::Wayland) return native.read(primary, value, finishing, budget);
    return run_command(command_for(backend, primary, false), false, std::string(), value, finishing, budget);
}
bool same_value(SecretView first, SecretView second) {
    return first.size() == second.size() && sodium_memcmp(first.data(), second.data(), first.size()) == 0;
}
bool copy_selection(WaylandClipboard& native, ClipboardBackend backend, bool primary, SecretView value) {
    if (!write_selection(native, backend, primary, value)) return false;
    SecretBytes observed;
    return read_selection(native, backend, primary, observed, false) && same_value(observed, value);
}
}
void ClipboardQueue::copy(SecretView value) {
    ClipboardBackend backend;
    if (!select_backend(backend, wayland_)) throw std::runtime_error(
        "clipboard backend not found or Wayland data-control unavailable: install xclip/xsel for X11 or enable Wayland data-control");
    // xsel reports success after silently truncating at NUL. Such a prefix
    // cannot be compared safely with our cleanup candidate afterwards.
    if (backend == ClipboardBackend::Xsel && std::memchr(value.data(), '\0', value.size()))
        throw std::runtime_error("xsel cannot copy a value containing a NUL byte; use xclip or native Wayland");
    // An unsuccessful helper may still have delivered the value. Retain its
    // cleanup job before attempting the write, together with earlier jobs.
    schedule(backend, false, value);
    if (!copy_selection(wayland_, backend, false, value)) throw std::runtime_error("cannot confirm clipboard write (backend failed, timed out or value differs); cleanup remains scheduled");
    confirmed(backend, false);
    schedule(backend, true, value);
    if (copy_selection(wayland_, backend, true, value)) confirmed(backend, true);
}
void ClipboardQueue::schedule(ClipboardBackend backend, bool primary, SecretView value) {
    if (jobs_.size() >= 32) throw std::runtime_error("too many unconfirmed clipboard writes; retry after cleanup");
    jobs_.emplace_back(backend, primary, value);
}
void ClipboardQueue::confirmed(ClipboardBackend backend, bool primary) {
    uncertain_[selection(backend, primary)] = false;
    // The last job was confirmed; only then supersede previous candidates.
    for (size_t i = 0; i + 1 < jobs_.size();) {
        if (jobs_[i].backend == backend && jobs_[i].primary == primary) jobs_.erase(jobs_.begin() + i);
        else ++i;
    }
}
bool ClipboardQueue::expire(bool force) {
    const auto now = BootClock::now();
    bool ok = true;
    const auto forget_unused_owners = [&] {
        for (bool primary : {false, true}) {
            const bool pending = std::any_of(jobs_.begin(), jobs_.end(), [&](const Job& job) {
                return job.backend == ClipboardBackend::Wayland && job.primary == primary;
            });
            if (!pending) wayland_.forget(primary);
        }
    };
    for (auto it = jobs_.begin(); it != jobs_.end();) {
        if (now >= it->hard_deadline) {
            uncertain_[selection(it->backend, it->primary)] = true;
            it = jobs_.erase(it);
        }
        else { if (force) it->deadline = now; ++it; }
    }
    forget_unused_owners();
    const auto budget = now + std::chrono::seconds(4);
    for (auto it = jobs_.begin(); it != jobs_.end();) {
        if (BootClock::now() >= budget) { forget_unused_owners(); return false; }
        if (!force && now < it->deadline) { ++it; continue; }
        SecretBytes current;
        bool complete = false;
        try {
            const bool read = read_selection(wayland_, it->backend, it->primary, current, force, budget);
            const bool matches = read && same_value(current, it->value);
            complete = read && !matches;
            if (matches && BootClock::now() < budget &&
                write_selection(wayland_, it->backend, it->primary, std::string(), force, budget)) {
                SecretBytes observed;
                // A helper's exit status does not confirm that its owner or
                // compositor changed the value. Preserve the job on doubt.
                complete = BootClock::now() < budget &&
                    read_selection(wayland_, it->backend, it->primary, observed, force, budget) &&
                    !same_value(observed, it->value);
            }
        } catch (const std::exception&) { /* Treat helper setup/allocation failures as retryable. */ }
        if (complete) { it = jobs_.erase(it); continue; }
        ok = false;
        if (++it->attempts >= 8) {
            uncertain_[selection(it->backend, it->primary)] = true;
            it = jobs_.erase(it); continue;
        }
        const unsigned delay = 1u << (it->attempts > 5 ? 5 : it->attempts - 1);
        it->deadline = BootClock::now() + std::chrono::seconds(delay);
        ++it;
    }
    forget_unused_owners();
    if (uncertain() && (force || now >= status_deadline_)) {
        status_deadline_ = now + std::chrono::seconds(30);
        for (size_t checked = 0; checked < uncertain_.size(); ++checked) {
            if (BootClock::now() >= budget) break;
            const size_t index = status_cursor_;
            status_cursor_ = (status_cursor_ + 1) % uncertain_.size();
            if (!uncertain_[index]) continue;
            SecretBytes current;
            try {
                if (read_selection(wayland_, static_cast<ClipboardBackend>(index / 2), index % 2, current, force, budget) && current.empty())
                    uncertain_[index] = false;
            } catch (const std::exception&) { /* Keep the failure visible. */ }
        }
    }
    return ok && !uncertain();
}
