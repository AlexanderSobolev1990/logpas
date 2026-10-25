#pragma once
#include <chrono>
#include <ctime>
#include <stdexcept>

// Linux monotonic time including suspend. Wall-clock changes must not extend
// a security deadline, and sleeping must not pause it either.
struct BootClock {
    using duration = std::chrono::nanoseconds;
    using rep = duration::rep;
    using period = duration::period;
    using time_point = std::chrono::time_point<BootClock>;
    static constexpr bool is_steady = true;
    static time_point now() {
        timespec value{};
        if (clock_gettime(CLOCK_BOOTTIME, &value) != 0)
            throw std::runtime_error("cannot read suspend-aware clock");
        return time_point(std::chrono::seconds(value.tv_sec) + std::chrono::nanoseconds(value.tv_nsec));
    }
};
