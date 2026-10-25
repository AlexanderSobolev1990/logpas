#pragma once
#include "fs.hpp"
#include "secure_memory.hpp"
#include "clipboard.hpp"
#include "clock.hpp"
#include <chrono>
#include <cstdint>
#include <mutex>

// Wire commands are explicit; neither the protocol nor the client exposes a key.
enum class Command : std::uint32_t {
    Info = 1, Lock, Forget, Init, ValidateBackup, Recover, Import, ChangePassword,
    Add, Update, Delete, Show, CopyPassword, CopyLogin, Search, List, All, Export
};
enum class Result : std::uint32_t { Ok, NeedAuth, Error, DurabilityUncertain };
struct Request {
    Command command = Command::Info;
    unsigned timeout = 120;
    std::uint64_t ticket = 0;
    bool authenticated = false;
    Password password, new_password, entry_password;
    std::string site, login;
    SecretBytes json;
    Request() = default;
    Request(Request&&) = default;
    Request& operator=(Request&&) = default;
    ~Request() { secure_clear(site); secure_clear(login); }
};
struct Response {
    Result result = Result::Ok;
    std::uint64_t ticket = 0;
    std::uint64_t auth_epoch = 0;
    unsigned flags = 0; // 1: primary exists, 2: backup exists
    SecretBytes payload;
    std::string message;
};
bool mutates_vault(Command command);
bool requires_fresh_password(Command command);

class VaultService {
public:
    VaultService(ClipboardQueue& clipboard, std::mutex& clipboard_mutex);
    Response info();
    Response execute(Request& request, int client_fd = -1);
    void lock();
    void expire();
    bool idle();
private:
    using Clock = BootClock;
    void expire_locked();
    void invalidate_locked();
    Response run(Request& request, int client_fd);
    Response need_auth();
    std::mutex mutex_;
    SecureKey key_, recovery_key_;
    VaultStamp stamp_{}, recovery_stamp_{}, recovery_primary_{};
    bool recovery_primary_exists_ = false;
    Clock::time_point deadline_{}, recovery_deadline_{}, challenge_deadline_{};
    std::uint64_t epoch_ = 0, auth_epoch_ = 0, recovery_ticket_ = 0;
    ClipboardQueue& clipboard_;
    std::mutex& clipboard_mutex_;
};
