#include "secure_input.hpp"
#include "secure_memory.hpp"
#include <termios.h>
#include <unistd.h>
#include <signal.h>
#include <cerrno>
#include <iostream>
#include <stdexcept>

namespace {
volatile sig_atomic_t interrupted = 0;
void signal_handler(int signal) { interrupted = signal; }
class TerminalEchoGuard {
public:
    explicit TerminalEchoGuard(bool hide) {
        if (!isatty(STDIN_FILENO)) throw std::runtime_error("stdin is not a terminal");
        if (!hide) return;
        if (tcgetattr(STDIN_FILENO, &old_) != 0) throw std::runtime_error("cannot read terminal attributes");
        termios term = old_; term.c_lflag &= ~ECHO;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &term) != 0) throw std::runtime_error("cannot disable terminal echo");
        changed_ = true;
    }
    ~TerminalEchoGuard() { if (changed_) tcsetattr(STDIN_FILENO, TCSANOW, &old_); }
private:
    termios old_{};
    bool changed_ = false;
};
std::string read_input(const std::string& prompt, bool hidden) {
    TerminalEchoGuard guard(hidden);
    check_interruption();
    std::cout << prompt << std::flush;
    std::string value;
    try {
        for (;;) {
            check_interruption();
            char c = 0;
            const ssize_t n = read(STDIN_FILENO, &c, 1);
            if (n < 0 && errno == EINTR) { check_interruption(); continue; }
            if (n <= 0) throw std::runtime_error("cannot read input");
            if (c == '\n') break;
            if (value.size() >= 65536) throw std::runtime_error("input is too long");
            value.push_back(c);
            sodium_memzero(&c, sizeof(c));
        }
    } catch (...) {
        secure_clear(value);
        std::cout << std::endl;
        throw;
    }
    if (hidden) std::cout << std::endl;
    return value;
}
}
void install_signal_handlers() {
    struct sigaction action{};
    action.sa_handler = signal_handler;
    sigemptyset(&action.sa_mask);
    for (int signal : {SIGINT, SIGTERM, SIGHUP})
        if (sigaction(signal, &action, nullptr) != 0) throw std::runtime_error("cannot install signal handler");
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &action, nullptr) != 0) throw std::runtime_error("cannot ignore SIGPIPE");
}
int interruption_signal() { return interrupted; }
void check_interruption() { if (interrupted) throw std::runtime_error("interrupted"); }
std::string read_password(const std::string& prompt) { return read_input(prompt, true); }
std::string read_confirmation(const std::string& prompt) { return read_input(prompt, false); }
