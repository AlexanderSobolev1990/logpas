#pragma once
#include <memory>
#include <string>
#include "secure_memory.hpp"
void install_signal_handlers();
int interruption_signal();
void check_interruption();
// Keep echo disabled across all secret fields, including a pasted repeat.
// Terminal settings are restored when the form ends or confirmation starts.
class PasswordInput {
public:
    PasswordInput();
    ~PasswordInput();
    Password read(const std::string& prompt);
    Password twice(const std::string& first, const std::string& second);
    std::string confirmation(const std::string& prompt);
    void discard_pending() const;
private:
    struct State;
    std::unique_ptr<State> state_;
};
