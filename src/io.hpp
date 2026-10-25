#pragma once
#include "secure_input.hpp"
#include "clock.hpp"
#include <unistd.h>
#include <sys/socket.h>
#include <poll.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <stdexcept>

class OwnedFd {
public:
    explicit OwnedFd(int fd = -1) : fd_(fd) {}
    ~OwnedFd() { reset(); }
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    OwnedFd(OwnedFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    OwnedFd& operator=(OwnedFd&& other) noexcept {
        if (this != &other) { reset(); fd_ = other.fd_; other.fd_ = -1; }
        return *this;
    }
    int get() const { return fd_; }
    void reset() { if (fd_ >= 0) close(fd_); fd_ = -1; }
    void finish() {
        const int fd = fd_; fd_ = -1;
        if (fd >= 0 && close(fd) != 0) throw std::runtime_error("cannot close file descriptor");
    }
private:
    int fd_;
};

// Clients keep both halves of the connection open until the response. A
// disconnected client must not leave a queued vault mutation behind.
inline void check_client_connected(int fd) {
    if (fd < 0) return;
    char byte;
    const ssize_t count = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    if (count == 0 || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
        throw std::runtime_error("request cancelled: client disconnected before saving");
}

// One absolute deadline covers the entire frame, including all partial reads.
class SocketStream {
public:
    SocketStream(int fd, unsigned seconds)
        : fd_(fd), deadline_(Clock::now() + std::chrono::seconds(seconds)) {}
    void send(const void* data, size_t size) { transfer(const_cast<void*>(data), size, true); }
    void receive(void* data, size_t size) { transfer(data, size, false); }
    void put32(std::uint32_t value) {
        unsigned char bytes[4];
        for (unsigned i = 0; i < 4; ++i) bytes[i] = static_cast<unsigned char>(value >> (i * 8));
        send(bytes, sizeof(bytes));
    }
    std::uint32_t get32() {
        unsigned char bytes[4]; receive(bytes, sizeof(bytes));
        std::uint32_t value = 0;
        for (unsigned i = 0; i < 4; ++i) value |= static_cast<std::uint32_t>(bytes[i]) << (i * 8);
        return value;
    }
    void put64(std::uint64_t value) { put32(static_cast<std::uint32_t>(value)); put32(static_cast<std::uint32_t>(value >> 32)); }
    std::uint64_t get64() { const auto low = get32(); return low | (static_cast<std::uint64_t>(get32()) << 32); }
private:
    using Clock = BootClock;
    void transfer(void* data, size_t size, bool sending) {
        auto* ptr = static_cast<unsigned char*>(data);
        while (size) {
            check_interruption();
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline_ - Clock::now()).count();
            if (remaining <= 0) throw std::runtime_error("session frame deadline exceeded");
            pollfd event{fd_, static_cast<short>(sending ? POLLOUT : POLLIN), 0};
            const int ready = poll(&event, 1, static_cast<int>(remaining > 100 ? 100 : remaining));
            if (ready < 0 && errno == EINTR) continue;
            if (ready < 0) throw std::runtime_error("session socket poll failed");
            if (!ready) continue;
            const ssize_t n = sending ? ::send(fd_, ptr, size, MSG_NOSIGNAL | MSG_DONTWAIT) : recv(fd_, ptr, size, MSG_DONTWAIT);
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (n <= 0) throw std::runtime_error("session agent connection failed");
            ptr += n; size -= static_cast<size_t>(n);
        }
    }
    int fd_;
    Clock::time_point deadline_;
};
