#pragma once
#include "secure_memory.hpp"
#include "clock.hpp"
#include <memory>

// Native data-control clipboard ownership. No external writer or temporary
// file receives the value. libwayland-client is an optional runtime library.
class WaylandClipboard {
public:
    WaylandClipboard();
    ~WaylandClipboard();
    bool available();
    bool write(bool primary, SecretView value, bool finishing, BootClock::time_point budget);
    bool read(bool primary, SecretBytes& value, bool finishing, BootClock::time_point budget);
    void forget(bool primary);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
