#include "secure_input.hpp"
#include "secure_memory.hpp"
#include "io.hpp"
#include <termios.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <poll.h>
#include <fcntl.h>
#include <atomic>
#include <cerrno>
#include <exception>
#include <iostream>
#include <stdexcept>

namespace {
static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal handling requires lock-free atomics");
std::atomic<int> interrupted{0};
void signal_handler(int signal) { interrupted.store(signal, std::memory_order_relaxed); }
class InputSignalMask {
public:
    InputSignalMask() {
        sigset_t signals;
        sigemptyset(&signals);
        for (int signal : {SIGINT, SIGTERM, SIGHUP, SIGQUIT}) sigaddset(&signals, signal);
        if (pthread_sigmask(SIG_BLOCK, &signals, &previous_) != 0)
            throw std::runtime_error("cannot protect terminal signal wait");
    }
    ~InputSignalMask() { pthread_sigmask(SIG_SETMASK, &previous_, nullptr); }
    void wait(int fd) const {
        check_interruption();
        pollfd event{fd, POLLIN, 0};
        // Unblock signals atomically with sleeping. A signal arriving after
        // the flag check remains pending until ppoll and cannot be lost.
        const int result = ppoll(&event, 1, nullptr, &previous_);
        const int error = errno;
        check_interruption();
        if (result < 0 && error != EINTR) throw std::runtime_error("cannot wait for terminal input");
    }
private:
    sigset_t previous_{};
};
int set_terminal(const termios& term) {
    int result;
    do { result = tcsetattr(STDIN_FILENO, TCSANOW, &term); } while (result != 0 && errno == EINTR);
    return result;
}
class TerminalInputGuard {
public:
    explicit TerminalInputGuard(bool hide) {
        if (!isatty(STDIN_FILENO)) throw std::runtime_error("stdin is not a terminal");
        // Reopen the tty to obtain independent file status flags. O_NONBLOCK
        // on dup(stdin) would also change the invoking shell's descriptor.
        input_ = OwnedFd(open("/proc/self/fd/0", O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC));
        if (input_.get() < 0) throw std::runtime_error("cannot open terminal input");
        if (!hide) return;
        if (tcgetattr(STDIN_FILENO, &old_) != 0) throw std::runtime_error("cannot read terminal attributes");
        termios term = old_;
        // Canonical input silently discards bytes past the kernel's line
        // limit. Read bytes ourselves, retaining signal and CR/LF handling.
        term.c_lflag &= ~(ECHO | ECHONL | ICANON | IEXTEN);
        term.c_cc[VMIN] = 1;
        term.c_cc[VTIME] = 0;
        if (set_terminal(term) != 0) throw std::runtime_error("cannot configure secure terminal input");
        changed_ = true;
    }
    ~TerminalInputGuard() {
        // Errors can also arise between reads (mismatch, RPC or save errors).
        // Drop pasted secrets before restoring the shell's input mode.
        if (std::uncaught_exception()) discard_pending();
        restore();
    }
    bool hidden() const { return changed_; }
    int input_fd() const { return input_.get(); }
    bool restore() {
        if (changed_ && set_terminal(old_) != 0) return false;
        changed_ = false;
        return true;
    }
    bool erase(unsigned char c) const { return matches(VERASE, c) || c == '\b' || c == 127; }
    bool kill_line(unsigned char c) const { return matches(VKILL, c); }
    bool kill_word(unsigned char c) const { return (old_.c_lflag & IEXTEN) && matches(VWERASE, c); }
    bool cancel(unsigned char c) const { return matches(VEOF, c); }
    void discard_pending() const {
        while (tcflush(STDIN_FILENO, TCIFLUSH) != 0 && errno == EINTR) {}
    }
private:
    bool matches(size_t index, unsigned char c) const {
        return old_.c_cc[index] != _POSIX_VDISABLE && c == old_.c_cc[index];
    }
    termios old_{};
    OwnedFd input_;
    bool changed_ = false;
};
template<class Buffer> void erase_last(Buffer& value) {
    if (value.empty()) return;
    size_t begin = value.size() - 1;
    while (begin && (static_cast<unsigned char>(value.data()[begin]) & 0xc0) == 0x80) --begin;
    const auto lead = static_cast<unsigned char>(value.data()[begin]);
    const size_t length = lead < 0x80 ? 1 : (lead >= 0xc2 && lead <= 0xdf ? 2 :
                          (lead >= 0xe0 && lead <= 0xef ? 3 : (lead >= 0xf0 && lead <= 0xf4 ? 4 : 1)));
    // Delete a complete UTF-8 code point; malformed byte sequences lose one
    // byte at a time. Password::resize wipes every removed byte.
    bool complete = value.size() - begin == length;
    if (complete && length > 1) {
        const auto second = static_cast<unsigned char>(value.data()[begin + 1]);
        if ((lead == 0xe0 && second < 0xa0) || (lead == 0xed && second >= 0xa0) ||
            (lead == 0xf0 && second < 0x90) || (lead == 0xf4 && second >= 0x90)) complete = false;
    }
    if (!complete) begin = value.size() - 1;
    value.resize(begin);
}
template<class Buffer> void erase_word(Buffer& value) {
    auto space = [&] { const char c = value.data()[value.size() - 1]; return c == ' ' || c == '\t'; };
    while (!value.empty() && space()) erase_last(value);
    while (!value.empty() && !space()) erase_last(value);
}
template<class Buffer> Buffer read_input(const std::string& prompt, bool hidden, TerminalInputGuard& guard) {
    check_interruption();
    std::cout << prompt << std::flush;
    if (!std::cout) {
        guard.discard_pending();
        throw std::runtime_error("cannot write stdout");
    }
    Buffer value;
    bool overflow = false;
    try {
        {
            InputSignalMask signals;
            for (;;) {
                signals.wait(guard.input_fd());
                char c = 0;
                const ssize_t n = read(guard.input_fd(), &c, 1);
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                if (n < 0 && errno == EINTR) { check_interruption(); continue; }
                if (n <= 0) throw std::runtime_error("cannot read input");
                if (c == '\n') {
                    if (overflow) throw std::runtime_error("input exceeds 4096 bytes");
                    break;
                }
                if (hidden) {
                    if (guard.cancel(static_cast<unsigned char>(c))) throw std::runtime_error("input cancelled");
                    if (overflow) { sodium_memzero(&c, sizeof(c)); continue; }
                    if (guard.erase(static_cast<unsigned char>(c))) { erase_last(value); continue; }
                    if (guard.kill_line(static_cast<unsigned char>(c))) { value.clear(); continue; }
                    if (guard.kill_word(static_cast<unsigned char>(c))) { erase_word(value); continue; }
                }
                if (value.size() >= Password::MAX_SIZE) {
                    sodium_memzero(&c, sizeof(c));
                    if (hidden) { overflow = true; continue; }
                    throw std::runtime_error("input exceeds 4096 bytes");
                }
                value.push_back(c);
                sodium_memzero(&c, sizeof(c));
            }
        }
        check_interruption();
        if (hidden) std::cout << std::endl;
        if (!std::cout) throw std::runtime_error("cannot write stdout");
    } catch (...) {
        value.clear();
        guard.discard_pending();
        std::cout << std::endl;
        throw;
    }
    return value;
}
}
void install_signal_handlers() {
    struct sigaction action{};
    action.sa_handler = signal_handler;
    sigemptyset(&action.sa_mask);
    for (int signal : {SIGINT, SIGTERM, SIGHUP, SIGQUIT})
        if (sigaction(signal, &action, nullptr) != 0) throw std::runtime_error("cannot install signal handler");
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &action, nullptr) != 0) throw std::runtime_error("cannot ignore SIGPIPE");
}
int interruption_signal() { return interrupted.load(std::memory_order_relaxed); }
void check_interruption() { if (interrupted.load(std::memory_order_relaxed)) throw std::runtime_error("interrupted"); }
struct PasswordInput::State {
    explicit State(bool hidden) : guard(hidden) {}
    TerminalInputGuard guard;
};
PasswordInput::PasswordInput() = default;
PasswordInput::~PasswordInput() = default;
Password PasswordInput::read(const std::string& prompt) {
    if (!state_ || !state_->guard.hidden()) state_.reset(new State(true));
    return read_input<Password>(prompt, true, state_->guard);
}
Password PasswordInput::twice(const std::string& first, const std::string& second) {
    Password value = read(first);
    Password repeat = read(second);
    if (value.empty()) throw std::runtime_error("password must not be empty");
    if (!value.equals(repeat)) throw std::runtime_error("password mismatch");
    return value;
}
std::string PasswordInput::confirmation(const std::string& prompt) {
    if (!state_) state_.reset(new State(false));
    if (!state_->guard.restore()) throw std::runtime_error("cannot restore terminal input");
    return read_input<std::string>(prompt, false, state_->guard);
}
void PasswordInput::discard_pending() const {
    if (state_) state_->guard.discard_pending();
}
