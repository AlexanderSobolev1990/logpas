#pragma once
#include "secure_memory.hpp"
#include "clock.hpp"
#include "wayland_clipboard.hpp"
#include <array>
#include <chrono>
#include <vector>

enum class ClipboardBackend { Wayland, Xclip, Xsel };
class ClipboardQueue {
public:
    void copy(SecretView value);
    bool expire(bool force = false);
    bool empty() const { return jobs_.empty() && !uncertain(); }
    bool pending() const { return !jobs_.empty(); }
private:
    struct Job {
        Job(ClipboardBackend b, bool p, SecretView v)
            : backend(b), primary(p), deadline(BootClock::now() + std::chrono::seconds(60)),
              hard_deadline(deadline + std::chrono::seconds(120)) {
            value.append(v.data(), v.size());
        }
        Job(Job&&) = default;
        Job& operator=(Job&&) = default;
        ClipboardBackend backend;
        bool primary;
        SecretBytes value;
        unsigned attempts = 0;
        BootClock::time_point deadline;
        BootClock::time_point hard_deadline;
    };
    void schedule(ClipboardBackend backend, bool primary, SecretView value);
    void confirmed(ClipboardBackend backend, bool primary);
    bool uncertain() const {
        for (bool value : uncertain_) if (value) return true;
        return false;
    }
    static size_t selection(ClipboardBackend backend, bool primary) {
        return static_cast<size_t>(backend) * 2 + (primary ? 1 : 0);
    }
    std::vector<Job> jobs_;
    WaylandClipboard wayland_;
    // No secret is retained after a job expires; keep only which selection
    // could not be cleared until a successful replacement or empty read.
    std::array<bool, 6> uncertain_{};
    BootClock::time_point status_deadline_{};
    size_t status_cursor_ = 0;
};
