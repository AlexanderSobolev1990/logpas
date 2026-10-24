#pragma once
#include <string>
void install_signal_handlers();
int interruption_signal();
void check_interruption();
std::string read_password(const std::string& prompt);
std::string read_confirmation(const std::string& prompt);
