#pragma once
#include "secure_memory.hpp"
#include <chrono>
#include <vector>

enum class ClipboardBackend { Wayland, Xclip, Xsel };
class ClipboardQueue {
public:
    void copy(SecretView value);
    bool expire(bool force = false);
    bool empty() const { return jobs_.empty(); }
private:
    struct Job {
        Job(ClipboardBackend b, bool p, SecretView v)
            : backend(b), primary(p), deadline(std::chrono::steady_clock::now() + std::chrono::seconds(60)),
              hard_deadline(deadline + std::chrono::seconds(120)) {
            value.append(v.data(), v.size());
        }
        Job(Job&&) = default;
        Job& operator=(Job&&) = default;
        ClipboardBackend backend;
        bool primary;
        SecretBytes value;
        unsigned attempts = 0;
        std::chrono::steady_clock::time_point deadline;
        std::chrono::steady_clock::time_point hard_deadline;
    };
    void schedule(ClipboardBackend backend, bool primary, SecretView value);
    void confirmed(ClipboardBackend backend, bool primary);
    std::vector<Job> jobs_;
};
