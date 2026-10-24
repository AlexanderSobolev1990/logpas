#pragma once

#include <sodium.h>

#include <string>
#include <vector>
#include <stdexcept>
#include <utility>

// A key never lives in a resizable std::vector. Refuse to cache it if the
// operating system cannot lock its guarded allocation in RAM.
class SecureKey {
public:
    SecureKey() = default;
    ~SecureKey() { reset(); }
    SecureKey(const SecureKey&) = delete;
    SecureKey& operator=(const SecureKey&) = delete;
    SecureKey(SecureKey&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    SecureKey& operator=(SecureKey&& other) noexcept {
        if (this != &other) { reset(); ptr_ = other.ptr_; other.ptr_ = nullptr; }
        return *this;
    }
    void allocate() {
        reset();
        ptr_ = static_cast<unsigned char*>(sodium_malloc(32));
        if (!ptr_) throw std::runtime_error("cannot allocate protected key memory");
        if (sodium_mlock(ptr_, 32) != 0) {
            reset();
            throw std::runtime_error("cannot lock key memory; check the memlock limit");
        }
        sodium_memzero(ptr_, 32);
    }
    void reset() { if (ptr_) { sodium_free(ptr_); ptr_ = nullptr; } }
    unsigned char* data() { return ptr_; }
    const unsigned char* data() const { return ptr_; }
    size_t size() const { return ptr_ ? 32 : 0; }
    explicit operator bool() const { return ptr_ != nullptr; }
private:
    unsigned char* ptr_ = nullptr;
};

inline void secure_clear(std::string& value) {
    if (!value.empty()) {
        sodium_memzero(&value[0], value.size());
        value.clear();
    }
}

inline void secure_clear(std::vector<unsigned char>& value) {
    if (!value.empty()) {
        sodium_memzero(value.data(), value.size());
        value.clear();
    }
}

class SecureStringGuard {
public:
    explicit SecureStringGuard(std::string& value) : value(value) {}

    ~SecureStringGuard() {
        secure_clear(value);
    }

    SecureStringGuard(const SecureStringGuard&) = delete;
    SecureStringGuard& operator=(const SecureStringGuard&) = delete;

private:
    std::string& value;
};

class SecureBufferGuard {
public:
    explicit SecureBufferGuard(std::vector<unsigned char>& value)
        : value(value) {}

    ~SecureBufferGuard() {
        secure_clear(value);
    }

    SecureBufferGuard(const SecureBufferGuard&) = delete;
    SecureBufferGuard& operator=(const SecureBufferGuard&) = delete;

private:
    std::vector<unsigned char>& value;
};
