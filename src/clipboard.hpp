#pragma once
#include "secure_memory.hpp"
#include <chrono>
#include <string>
#include <vector>

enum class ClipboardBackend { Wayland, Xclip, Xsel };

// Owned by the session agent, which outlives individual CLI commands.
class ClipboardQueue {
public:
    void copy(const std::string& value);
    void expire(bool force = false);
    bool empty() const { return jobs_.empty(); }
private:
    struct Job {
        Job(ClipboardBackend b, bool p, const std::string& v)
            : backend(b), primary(p), value(v),
              deadline(std::chrono::steady_clock::now() + std::chrono::seconds(60)) {}
        ~Job() { secure_clear(value); }
        Job(const Job&) = default;
        Job& operator=(const Job& other) {
            if (this != &other) {
                secure_clear(value);
                backend = other.backend; primary = other.primary;
                value = other.value; deadline = other.deadline;
            }
            return *this;
        }
        ClipboardBackend backend;
        bool primary;
        std::string value;
        std::chrono::steady_clock::time_point deadline;
    };
    void schedule(ClipboardBackend backend, bool primary, const std::string& value);
    std::vector<Job> jobs_;
};
