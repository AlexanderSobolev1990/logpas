#pragma once

#include <sodium.h>

#include <string>
#include <vector>
#include <stdexcept>
#include <utility>
#include <memory>
#include <cstring>

template<class T> class WipingAllocator : public std::allocator<T> {
public:
    using value_type = T;
    template<class U> struct rebind { using other = WipingAllocator<U>; };
    WipingAllocator() noexcept = default;
    template<class U> WipingAllocator(const WipingAllocator<U>&) noexcept {}
    T* allocate(size_t count) {
        if (count > std::allocator<T>().max_size()) throw std::bad_alloc();
        const size_t bytes = count * sizeof(T);
        auto* ptr = static_cast<T*>(sodium_malloc(bytes));
        if (!ptr) throw std::bad_alloc();
        if (sodium_mlock(ptr, bytes) != 0) {
            sodium_free(ptr);
            throw std::runtime_error("cannot lock secret memory (requested " + std::to_string(bytes) +
                " bytes); raise RLIMIT_MEMLOCK (memlock limit)");
        }
        return ptr;
    }
    void deallocate(T* ptr, size_t count) {
        if (ptr) sodium_memzero(ptr, count * sizeof(T));
        sodium_free(ptr);
    }
};

// No small-string buffer or unwiped allocations left behind by growth.
class SecretBytes {
public:
    SecretBytes() = default;
    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;
    SecretBytes(SecretBytes&&) noexcept = default;
    SecretBytes& operator=(SecretBytes&&) noexcept = default;
    ~SecretBytes() { clear(); }
    const char* data() const { return value_.empty() ? "" : value_.data(); }
    char* mutable_data() { return value_.data(); }
    size_t size() const { return value_.size(); }
    bool empty() const { return value_.empty(); }
    void resize(size_t size) {
        if (size < value_.size()) sodium_memzero(value_.data() + size, value_.size() - size);
        value_.resize(size);
    }
    void append(const char* data, size_t size) { value_.insert(value_.end(), data, data + size); }
    void append(const std::string& value) { append(value.data(), value.size()); }
    void append(const SecretBytes& value) { append(value.data(), value.size()); }
    void reserve(size_t size) { value_.reserve(size); }
    SecretBytes clone() const { SecretBytes copy; copy.append(*this); return copy; }
    void push_back(char c) { value_.push_back(c); }
    void clear() { if (!value_.empty()) sodium_memzero(value_.data(), value_.size()); value_.clear(); }
private:
    std::vector<char, WipingAllocator<char>> value_;
};

class Password {
public:
    static constexpr size_t MAX_SIZE = 4096;
    Password() = default;
    ~Password() { clear(); }
    Password(const Password&) = delete;
    Password& operator=(const Password&) = delete;
    Password(Password&& other) noexcept : value_(other.value_), size_(other.size_) { other.value_ = nullptr; other.size_ = 0; }
    Password& operator=(Password&& other) noexcept {
        if (this != &other) { clear(); value_ = other.value_; size_ = other.size_; other.value_ = nullptr; other.size_ = 0; }
        return *this;
    }
    void resize(size_t size) {
        if (size > MAX_SIZE) throw std::runtime_error("password exceeds 4096 bytes");
        if (!value_ && size) {
            value_ = static_cast<char*>(sodium_malloc(MAX_SIZE));
            if (!value_ || sodium_mlock(value_, MAX_SIZE) != 0) {
                clear(); throw std::runtime_error("cannot lock password memory; check the memlock limit");
            }
            sodium_memzero(value_, MAX_SIZE);
        }
        if (size < size_) sodium_memzero(value_ + size, size_ - size);
        size_ = size;
    }
    void push_back(char c) { const size_t old = size_; resize(old + 1); value_[old] = c; }
    const char* data() const { return value_ ? value_ : ""; }
    char* mutable_data() { return value_; }
    size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    void clear() { if (value_) sodium_free(value_); value_ = nullptr; size_ = 0; }
    bool equals(const Password& other) const {
        return size_ == other.size_ && sodium_memcmp(data(), other.data(), size_) == 0;
    }
private:
    char* value_ = nullptr;
    size_t size_ = 0;
};

struct SecretView {
    SecretView(const char* value) : ptr(value), length(std::strlen(value)) {}
    SecretView(const char* data, size_t size) : ptr(data), length(size) {}
    SecretView(const std::string& value) : ptr(value.data()), length(value.size()) {}
    SecretView(const SecretBytes& value) : ptr(value.data()), length(value.size()) {}
    SecretView(const Password& value) : ptr(value.data()), length(value.size()) {}
    const char* data() const { return ptr; }
    size_t size() const { return length; }
    const char* ptr;
    size_t length;
};

inline bool operator==(SecretView first, SecretView second) {
    return first.size() == second.size() && sodium_memcmp(first.data(), second.data(), first.size()) == 0;
}
inline bool operator==(const SecretBytes& first, SecretView second) { return SecretView(first) == second; }
inline bool operator!=(const SecretBytes& first, SecretView second) { return !(first == second); }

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
