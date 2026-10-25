#include "service.hpp"
#include "crypto.hpp"
#include "vault.hpp"
#include "secure_input.hpp"
#include "io.hpp"
#include <utility>

namespace {
std::uint64_t nonce() {
    std::uint64_t value = 0;
    do { randombytes_buf(&value, sizeof(value)); } while (!value);
    return value;
}
void decrypt(Vault& vault, const VaultData& data, const SecureKey& key) {
    auto plain = decrypt_data(data.cipher, key, data.nonce, data.tag);
    vault.parse_json(plain);
}
SaveResult save(VaultTransaction& transaction, Vault& vault, VaultData& data,
                const SecureKey& key, bool backup = true) {
    auto plain = vault.dump_json();
    data.cipher = encrypt_data(plain, key, data.nonce, data.tag);
    check_interruption();
    return transaction.save(data, backup);
}
void mark_save(Response& response, SaveResult result) {
    if (result == SaveResult::DurabilityUncertain) {
        response.result = Result::DurabilityUncertain;
        response.message = "vault was replaced, but durability or final state could not be confirmed. Reload before retrying";
    }
}
void append_line(SecretBytes& output, const std::string& value) {
    output.append(value); output.push_back('\n');
}
void append_display_line(SecretBytes& output, const std::string& value) {
    const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < value.size();) {
        const auto c = static_cast<unsigned char>(value[i]);
        if (c == '\\') { output.append("\\\\", 2); ++i; continue; }
        if (c == '\n' || c == '\r' || c == '\t') {
            output.push_back('\\'); output.push_back(c == '\n' ? 'n' : c == '\r' ? 'r' : 't'); ++i; continue;
        }
        size_t length = c < 0x80 ? 1 : c >= 0xc2 && c <= 0xdf ? 2 :
            c >= 0xe0 && c <= 0xef ? 3 : c >= 0xf0 && c <= 0xf4 ? 4 : 0;
        unsigned code = length == 1 ? c : length == 2 ? c & 0x1f : length == 3 ? c & 0x0f : c & 7;
        bool valid = length && length <= value.size() - i;
        for (size_t j = 1; valid && j < length; ++j) {
            const auto next = static_cast<unsigned char>(value[i + j]);
            valid = (next & 0xc0) == 0x80;
            code = (code << 6) | (next & 0x3f);
        }
        valid = valid && !(length == 3 && code < 0x800) && !(length == 4 && code < 0x10000) &&
            !(code >= 0xd800 && code <= 0xdfff) && code <= 0x10ffff;
        if (!valid || c < 32 || c == 127) {
            const char escaped[] = {'\\', 'x', hex[c >> 4], hex[c & 15]};
            output.append(escaped, sizeof(escaped)); ++i;
        } else if (code >= 0x80 && code <= 0x9f) {
            const char escaped[] = {'\\', 'u', '0', '0', hex[code >> 4], hex[code & 15]};
            output.append(escaped, sizeof(escaped)); i += length;
        } else { output.append(value.data() + i, length); i += length; }
    }
    output.push_back('\n');
}
}
bool mutates_vault(Command command) {
    return command == Command::Init || command == Command::Recover || command == Command::Import ||
           command == Command::ChangePassword || command == Command::Add || command == Command::Update || command == Command::Delete;
}
bool requires_fresh_password(Command command) {
    return command == Command::Delete || command == Command::All || command == Command::Export ||
           command == Command::ChangePassword || command == Command::ValidateBackup || command == Command::Import;
}
VaultService::VaultService(ClipboardQueue& clipboard, std::mutex& clipboard_mutex)
    : epoch_(nonce()), auth_epoch_(nonce()), clipboard_(clipboard), clipboard_mutex_(clipboard_mutex) {}
void VaultService::invalidate_locked() {
    key_.reset(); recovery_key_.reset(); recovery_ticket_ = 0; epoch_ = nonce();
}
void VaultService::expire_locked() {
    if (key_) {
        bool valid = Clock::now() < deadline_;
        try { valid = valid && current_vault_stamp() == stamp_; } catch (...) { valid = false; }
        if (!valid) { key_.reset(); epoch_ = nonce(); }
    }
    if (recovery_key_ && Clock::now() >= recovery_deadline_) {
        recovery_key_.reset(); recovery_ticket_ = 0;
    }
}
void VaultService::expire() {
    std::unique_lock<std::mutex> lock(mutex_, std::try_to_lock);
    if (lock.owns_lock()) expire_locked();
}
void VaultService::lock() {
    std::lock_guard<std::mutex> lock(mutex_);
    invalidate_locked();
    auth_epoch_ = nonce();
}
bool VaultService::idle() {
    std::unique_lock<std::mutex> lock(mutex_, std::try_to_lock);
    return lock.owns_lock() && !key_ && !recovery_key_ && Clock::now() >= challenge_deadline_;
}
Response VaultService::need_auth() {
    // Keep this challenge's agent alive while the user enters a password.
    // This retains only a random generation identifier, never a key.
    challenge_deadline_ = Clock::now() + std::chrono::seconds(120);
    Response response;
    response.result = Result::NeedAuth; response.auth_epoch = auth_epoch_;
    response.message = "session locked, expired or changed; enter the master password";
    return response;
}
Response VaultService::info() {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked();
    Response response;
    response.flags = (vault_exists() ? 1u : 0u) | (vault_exists(true) ? 2u : 0u);
    if (key_) response.ticket = epoch_;
    response.auth_epoch = auth_epoch_;
    challenge_deadline_ = Clock::now() + std::chrono::seconds(120);
    return response;
}
Response VaultService::execute(Request& request, int client_fd) {
    try {
        if (request.timeout > 3600) throw std::runtime_error("invalid session timeout");
        if (request.command == Command::Info) return info();
        if (request.command == Command::Lock) { lock(); return Response{}; }
        if (request.command == Command::Forget) {
            std::lock_guard<std::mutex> state(mutex_);
            invalidate_locked(); return Response{};
        }
        return run(request, client_fd);
    } catch (const std::exception& error) {
        Response response; response.result = Result::Error; response.message = error.what(); return response;
    }
}
Response VaultService::run(Request& request, int client_fd) {
    Response response;
    Vault imported;
    if (request.command == Command::Import) imported.parse_json(request.json);
    request.json.clear();
    const bool copying = request.command == Command::CopyPassword || request.command == Command::CopyLogin;
    const bool backup = request.command == Command::ValidateBackup || request.command == Command::Recover;
    SecureKey candidate;
    VaultStamp completed_stamp{};
    std::uint64_t authorized_epoch = 0;
    {
        // Wait for the file lock without holding the session mutex: another
        // process cannot prevent the expiry thread from wiping an idle key.
        VaultTransaction transaction(mutates_vault(request.command), backup, client_fd);
        std::unique_lock<std::mutex> state(mutex_);
        check_client_connected(client_fd);
        expire_locked();
        // A password captured before --lock is stale too. Check this before
        // deriving a key, clearing a no-cache session or changing any files.
        if ((request.authenticated || request.command == Command::Init || request.command == Command::Import) &&
            request.ticket != auth_epoch_) return need_auth();
        VaultData data = transaction.data();
        if (request.command == Command::Init) {
            if (transaction.exists()) throw std::runtime_error("vault already exists");
            if (vault_exists(true)) throw std::runtime_error("backup exists; use --recover");
            if (request.new_password.empty()) throw std::runtime_error("password must not be empty");
            data.salt = make_salt(); candidate = derive_key(request.new_password, data.salt);
            request.new_password.clear();
            Vault empty;
            mark_save(response, save(transaction, empty, data, candidate));
            response.message = response.result == Result::Ok ? "vault initialized" : response.message;
        } else if (request.command == Command::Recover) {
            if (!transaction.exists()) throw std::runtime_error("backup not found");
            if (!recovery_key_ || request.ticket != recovery_ticket_ || Clock::now() >= recovery_deadline_)
                return need_auth();
            if (data.stamp != recovery_stamp_ || vault_exists() != recovery_primary_exists_ ||
                (recovery_primary_exists_ && current_vault_stamp() != recovery_primary_))
                throw std::runtime_error("vault or backup changed while confirmation was pending; restart recovery");
            Vault recovered; decrypt(recovered, data, recovery_key_);
            candidate = std::move(recovery_key_);
            mark_save(response, transaction.save(data, false));
            invalidate_locked();
            response.message = response.result == Result::Ok ? "vault restored from backup" : response.message;
        } else {
            if (!transaction.exists() && request.command != Command::Import) {
                if (!backup && vault_exists(true)) throw std::runtime_error("vault missing; backup exists, use --recover");
                throw std::runtime_error(backup ? "backup not found" : "vault not found; create it with --init or import with --enc");
            }
            if (!transaction.exists() && vault_exists(true)) throw std::runtime_error("backup exists; use --recover before importing");
            if (!request.timeout && request.command != Command::ValidateBackup) invalidate_locked();
            const SecureKey* active = nullptr;
            Vault vault;
            if (transaction.exists()) {
                if (request.authenticated) {
                    candidate = derive_key(request.password, data.salt); request.password.clear();
                    active = &candidate;
                } else {
                    if (requires_fresh_password(request.command) || !request.timeout || !key_ ||
                        request.ticket != epoch_ || data.stamp != stamp_ || Clock::now() >= deadline_)
                        return need_auth();
                    active = &key_;
                }
                decrypt(vault, data, *active);
            }
            if (request.command == Command::ValidateBackup) {
                recovery_key_ = std::move(candidate); recovery_stamp_ = data.stamp;
                recovery_primary_exists_ = vault_exists();
                if (recovery_primary_exists_) recovery_primary_ = current_vault_stamp();
                recovery_deadline_ = Clock::now() + std::chrono::seconds(30);
                recovery_ticket_ = nonce(); response.ticket = recovery_ticket_;
                return response;
            }
            if (request.command == Command::Import || request.command == Command::ChangePassword) {
                if (request.new_password.empty()) throw std::runtime_error("password must not be empty");
                data.salt = make_salt(); candidate = derive_key(request.new_password, data.salt);
                request.new_password.clear(); active = &candidate;
                if (request.command == Command::Import) vault = std::move(imported);
                mark_save(response, save(transaction, vault, data, *active));
                invalidate_locked();
                if (request.command == Command::ChangePassword && response.result == Result::Ok)
                    response.message = "master password changed";
            } else if (request.command == Command::Add || request.command == Command::Update) {
                std::string password(request.entry_password.data(), request.entry_password.size());
                SecureStringGuard guard(password);
                Entry entry(request.site, request.login, password); request.entry_password.clear();
                if (request.command == Command::Add) vault.add(entry);
                else if (!vault.update(entry)) throw std::runtime_error("entry not found");
                mark_save(response, save(transaction, vault, data, *active));
            } else if (request.command == Command::Delete) {
                if (!vault.remove(request.site)) throw std::runtime_error("entry not found");
                mark_save(response, save(transaction, vault, data, *active));
            } else if (request.command == Command::Show || copying) {
                const Entry* entry = vault.find(request.site);
                if (!entry) throw std::runtime_error("entry not found");
                if (copying) response.payload.append(request.command == Command::CopyPassword ? entry->password : entry->login);
                else { append_display_line(response.payload, entry->login); append_display_line(response.payload, entry->password); }
            } else if (request.command == Command::List || request.command == Command::Search) {
                for (const auto& site : vault.search_sites(request.command == Command::Search ? request.site : ""))
                    append_line(response.payload, site);
            } else if (request.command == Command::All || request.command == Command::Export) {
                response.payload = vault.dump_json();
            } else throw std::runtime_error("unknown vault operation");
        }
        completed_stamp = data.stamp;
        authorized_epoch = epoch_;
        if (!copying) {
            if (response.result == Result::Ok && request.timeout) {
                if (candidate) key_ = std::move(candidate);
                stamp_ = data.stamp; deadline_ = Clock::now() + std::chrono::seconds(request.timeout);
            } else if (!request.timeout || response.result != Result::Ok) invalidate_locked();
            return response;
        }
    }
    // Clipboard helpers get one value; no session mutex or file lock is held.
    // The expiry thread remains able to wipe the key during helper failures.
    {
        std::lock_guard<std::mutex> clipboard_lock(clipboard_mutex_);
        {
            std::lock_guard<std::mutex> state(mutex_);
            expire_locked();
            if (epoch_ != authorized_epoch) return need_auth();
        }
        check_client_connected(client_fd);
        clipboard_.copy(response.payload);
    }
    response.payload.clear();
    response.message = request.command == Command::CopyPassword ? "password copied to clipboard" : "login copied to clipboard";
    {
        std::lock_guard<std::mutex> state(mutex_);
        expire_locked();
        if (request.timeout && epoch_ == authorized_epoch && current_vault_stamp() == completed_stamp && (candidate || key_)) {
            if (candidate) key_ = std::move(candidate);
            stamp_ = completed_stamp; deadline_ = Clock::now() + std::chrono::seconds(request.timeout);
        }
    }
    return response;
}
