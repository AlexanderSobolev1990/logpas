#pragma once
#include "fs.hpp"
#include "secure_memory.hpp"
#include <cstdint>

// No secret is written to the socket pathname: messages travel through a
// peer-checked Unix socket. The daemon stores the key only in locked RAM.
bool session_get_key(const VaultStamp& stamp, SecureKey& key, std::uint64_t& generation);
void session_store_key(const VaultStamp& stamp, const SecureKey& key, unsigned seconds,
                       std::uint64_t generation = 0);
void session_lock();
void session_forget_key();
void session_copy(const std::string& value);
int run_session_agent(int ready_fd);
