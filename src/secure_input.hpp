#pragma once
#include <string>
#include "secure_memory.hpp"
void install_signal_handlers();
int interruption_signal();
void check_interruption();
Password read_password(const std::string& prompt);
std::string read_confirmation(const std::string& prompt);
