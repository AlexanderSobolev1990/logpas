#include "service.hpp"
#include "crypto.hpp"
#include "vault.hpp"
#include "secure_input.hpp"
#include "io.hpp"
#include "display.hpp"
#include "text.hpp"
#include <utility>
#include <algorithm>
#include <cstring>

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
                const SecureKey& key, bool backup = true, const VaultData* replacement_backup = nullptr) {
    auto plain = vault.dump_json();
    data.cipher = encrypt_data(plain, key, data.nonce, data.tag);
    check_interruption();
    return transaction.save(data, backup, replacement_backup);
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
SecureKey copy_key(const SecureKey& key) {
    SecureKey copy; copy.allocate();
    std::memcpy(copy.data(), key.data(), key.size());
    return copy;
}
EntryRevision entry_revision(const Entry& entry, const SecureKey& key) {
    // A keyed revision binds the preview to all fields without publishing a
    // password hash that could be guessed offline. Use a separate MAC subkey.
    SecureKey revision_key; revision_key.allocate();
    if (crypto_kdf_derive_from_key(revision_key.data(), revision_key.size(), 1, "LPEntry1", key.data()) != 0)
        throw std::runtime_error("cannot derive entry revision key");
    SecretBytes fields;
    for (const auto value : {SecretView(entry.site), SecretView(entry.login), SecretView(entry.password)}) {
        for (unsigned i = 0; i < 8; ++i)
            fields.push_back(static_cast<char>(static_cast<std::uint64_t>(value.size()) >> (i * 8)));
        fields.append(value.data(), value.size());
    }
    EntryRevision revision{};
    if (crypto_generichash(revision.data(), revision.size(),
            reinterpret_cast<const unsigned char*>(fields.data()), fields.size(),
            revision_key.data(), revision_key.size()) != 0)
        throw std::runtime_error("cannot calculate entry revision");
    return revision;
}
void render_table(SecretBytes& output, const Vault& vault, const std::string& query, unsigned columns) {
    // Keep only measurements across rows; UTF-8 spans are rebuilt one row at a
    // time so a large vault cannot multiply the table's temporary memory use.
    struct Row {
        size_t number, site_width, login_width;
    };
    std::vector<Row> rows;
    size_t site_width = 4, login_width = 5;
    const size_t number_width = std::max<size_t>(3, std::to_string(vault.records().size()).size());
    for (size_t i = 0; i < vault.records().size(); ++i) {
        const auto& entry = vault.records()[i];
        if (entry.site.find(query) == std::string::npos) continue;
        const DisplayText site(entry.site), login(entry.login);
        rows.push_back({i + 1, site.width(), login.width()});
        site_width = std::max(site_width, site.width());
        login_width = std::max(login_width, login.width());
    }
    if (rows.empty()) {
        output.append(query.empty() ? "Vault is empty.\n" : "No matching entries.\n");
        return;
    }
    const size_t available = columns - number_width - 6;
    if (site_width + login_width > available) {
        const auto natural_site_width = site_width;
        site_width = std::min(site_width, available / 2);
        login_width = std::min(login_width, available - site_width);
        site_width = std::min(natural_site_width, available - login_width);
    }
    DisplayText("No.").append(output, number_width, true); output.append(" | ", 3);
    DisplayText("Site").append(output, site_width, true); output.append(" | ", 3);
    DisplayText("Login").append(output, login_width, true); output.push_back('\n');
    output.append(std::string(number_width, '-')); output.append("-+-", 3);
    output.append(std::string(site_width, '-')); output.append("-+-", 3);
    output.append(std::string(login_width, '-')); output.push_back('\n');
    bool shortened = false;
    for (const auto& row : rows) {
        const auto& entry = vault.records()[row.number - 1];
        const std::string number = std::to_string(row.number);
        append_spaces(output, number_width - number.size()); output.append(number); output.append(" | ", 3);
        DisplayText(entry.site).append(output, site_width, true); output.append(" | ", 3);
        DisplayText(entry.login).append(output, login_width, true); output.push_back('\n');
        shortened = shortened || row.site_width > site_width || row.login_width > login_width;
    }
    if (shortened) output.append("… marks shortened fields; copying uses the complete value.\n");
}
}
bool mutates_vault(Command command) {
    return command == Command::Init || command == Command::Recover || command == Command::Import ||
           command == Command::ChangePassword || command == Command::Add || command == Command::Update ||
           command == Command::Delete || command == Command::PurgeBackup;
}
VaultService::VaultService(ClipboardQueue& clipboard, std::mutex& clipboard_mutex)
    : epoch_(nonce()), auth_epoch_(nonce()), clipboard_(clipboard), clipboard_mutex_(clipboard_mutex) {}
void VaultService::invalidate_locked() {
    key_.reset(); recovery_key_.reset(); recovery_ticket_ = 0; epoch_ = nonce();
    session_timeout_ = 75;
}
void VaultService::expire_locked() {
    if (key_) {
        bool valid = Clock::now() < deadline_;
        try { valid = valid && current_vault_stamp() == stamp_; } catch (...) { valid = false; }
        if (!valid) { key_.reset(); epoch_ = nonce(); session_timeout_ = 75; }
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
Response VaultService::info(const std::string& scope) {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked();
    Response response;
    response.flags = (vault_exists() ? 1u : 0u) | (vault_exists(true) ? 2u : 0u);
    if (response.flags & 2u) response.entry_revision = current_vault_stamp(true);
    if (key_) response.ticket = epoch_;
    response.auth_epoch = auth_epoch_;
    const auto snapshot = snapshots_.find(scope);
    if (snapshot != snapshots_.end()) response.selection = snapshot->second.token;
    challenge_deadline_ = Clock::now() + std::chrono::seconds(120);
    return response;
}
Response VaultService::status() {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked();
    Response response;
    if (key_) {
        const auto nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline_ - Clock::now()).count();
        const auto seconds = std::max<std::int64_t>(0, (nanoseconds + 999999999) / 1000000000);
        response.message = "Vault unlocked: " + std::to_string(seconds) + " seconds remaining; idle timeout " + std::to_string(session_timeout_) + " seconds";
    } else response.message = "Vault locked; idle timeout 75 seconds";
    return response;
}
Response VaultService::publish_list(const Request& request) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = snapshots_.find(request.scope);
    if (request.scope.empty() || !request.selection || found == snapshots_.end())
        throw std::runtime_error("numbered list is unavailable; run logpas again");
    auto& snapshot = found->second;
    const auto current = current_vault_stamp();
    if (snapshot.pending_token == request.selection && snapshot.pending_stamp == current &&
        Clock::now() - snapshot.pending_since < std::chrono::seconds(120)) {
        snapshot.stamp = snapshot.pending_stamp;
        snapshot.token = snapshot.pending_token; snapshot.pending_token = 0;
        snapshot.used = Clock::now();
    } else if (snapshot.token != request.selection || snapshot.stamp != current)
        throw std::runtime_error("numbered list changed before display completed; run logpas again");
    Response response; response.selection = snapshot.token;
    return response;
}
Response VaultService::execute(Request& request, int client_fd) {
    try {
        if (request.timeout > 3600) throw std::runtime_error("invalid session timeout");
        if (request.columns < 20 || request.columns > 240) throw std::runtime_error("invalid table width");
        if (request.command == Command::Info) return info(request.scope);
        if (request.command == Command::Status) return status();
        if (request.command == Command::PublishList) return publish_list(request);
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
        if (request.inherit_timeout) request.timeout = session_timeout_;
        // A password captured before --lock is stale too. Check this before
        // deriving a key, clearing a no-cache session or changing any files.
        if ((request.authenticated || request.command == Command::Init ||
             (request.command == Command::Import && !transaction.exists())) &&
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
                bool decrypted = false;
                if (request.authenticated) {
                    candidate = derive_key(request.password, data.salt); request.password.clear();
                    active = &candidate;
                } else {
                    if (!request.timeout || !key_ || request.ticket != epoch_ || Clock::now() >= deadline_ ||
                        (!backup && data.stamp != stamp_))
                        return need_auth();
                    active = &key_;
                    if (backup) {
                        SecretBytes plain;
                        try { plain = decrypt_data(data.cipher, *active, data.nonce, data.tag); }
                        catch (const std::exception&) { return need_auth(); }
                        vault.parse_json(plain); decrypted = true;
                        candidate = copy_key(key_); active = &candidate;
                    }
                }
                if (!decrypted) decrypt(vault, data, *active);
                // Authentication succeeds independently of a later lookup,
                // save or clipboard error. Only verified keys enter the cache.
                if (request.authenticated && !backup && request.timeout) {
                    key_ = std::move(candidate); active = &key_;
                    stamp_ = data.stamp; session_timeout_ = request.timeout;
                    deadline_ = Clock::now() + std::chrono::seconds(request.timeout);
                }
            }
            if (request.command == Command::ValidateBackup) {
                recovery_key_ = std::move(candidate); recovery_stamp_ = data.stamp;
                recovery_primary_exists_ = vault_exists();
                if (recovery_primary_exists_) recovery_primary_ = current_vault_stamp();
                recovery_deadline_ = Clock::now() + std::chrono::seconds(30);
                recovery_ticket_ = nonce(); response.ticket = recovery_ticket_;
                return response;
            }
            if (request.by_number) {
                const auto snapshot = snapshots_.find(request.scope);
                if (request.scope.empty() || snapshot == snapshots_.end() || !snapshot->second.token)
                    throw std::runtime_error("show the numbered list with logpas first");
                if (!request.selection || request.selection != snapshot->second.token || snapshot->second.stamp != data.stamp)
                    throw std::runtime_error("the numbered list has changed; run logpas again before selecting a number");
                if (request.site.empty() || request.site.find_first_not_of("0123456789") != std::string::npos)
                    throw std::runtime_error("record number must be a positive integer");
                unsigned long number = 0;
                try { number = std::stoul(request.site); } catch (...) { throw std::runtime_error("record number is out of range"); }
                if (!number || number > vault.records().size()) throw std::runtime_error("record number is out of range");
                request.site = vault.records()[number - 1].site;
            }
            if (request.command == Command::Update || request.command == Command::Delete) {
                const auto* entry = vault.find(request.site);
                if (!entry) throw std::runtime_error("entry not found");
                const auto revision = entry_revision(*entry, *active);
                if (sodium_memcmp(revision.data(), request.entry_revision.data(), revision.size()) != 0)
                    throw std::runtime_error("entry changed since preview; inspect it again before saving or deleting");
            }
            if (request.command == Command::Import || request.command == Command::ChangePassword) {
                if (request.new_password.empty()) throw std::runtime_error("password must not be empty");
                data.salt = make_salt(); candidate = derive_key(request.new_password, data.salt);
                request.new_password.clear(); active = &candidate;
                VaultData rekeyed_backup;
                if (transaction.exists()) {
                    rekeyed_backup.salt = data.salt;
                    auto previous = vault.dump_json();
                    rekeyed_backup.cipher = encrypt_data(previous, *active, rekeyed_backup.nonce, rekeyed_backup.tag);
                }
                if (request.command == Command::Import) vault = std::move(imported);
                mark_save(response, save(transaction, vault, data, *active, true,
                    transaction.exists() ? &rekeyed_backup : nullptr));
                invalidate_locked();
                if (request.command == Command::ChangePassword && response.result == Result::Ok)
                    response.message = "master password changed";
            } else if (request.command == Command::PurgeBackup) {
                if (!vault_exists(true)) throw std::runtime_error("backup not found");
                if (request.entry_revision != current_vault_stamp(true))
                    throw std::runtime_error("backup changed while confirmation was pending; restart --purge-backup");
                const auto result = transaction.purge_backup();
                recovery_key_.reset(); recovery_ticket_ = 0;
                if (result == SaveResult::DurabilityUncertain) {
                    response.result = Result::DurabilityUncertain;
                    response.message = "backup was removed, but directory synchronization failed; inspect before retrying";
                } else response.message = "backup removed";
            } else if (request.command == Command::Add || request.command == Command::Update) {
                Entry entry(request.site, request.login, request.entry_password); request.entry_password.clear();
                if (request.command == Command::Update) {
                    const auto* previous = vault.find(request.site);
                    if (!previous) throw std::runtime_error("entry not found");
                    if (request.keep_login) entry.login = previous->login;
                    if (request.keep_password) entry.password = previous->password.clone();
                    if (request.keep_login && request.keep_password) throw std::runtime_error("no update fields were supplied");
                }
                if (request.command == Command::Add) vault.add(entry);
                else if (!vault.update(entry)) throw std::runtime_error("entry not found");
                mark_save(response, save(transaction, vault, data, *active));
            } else if (request.command == Command::Delete) {
                if (!vault.remove(request.site)) throw std::runtime_error("entry not found");
                mark_save(response, save(transaction, vault, data, *active));
            } else if (request.command == Command::Show || request.command == Command::Describe || copying) {
                const Entry* entry = vault.find(request.site);
                if (!entry) throw std::runtime_error("entry not found");
                if (copying) {
                    if (request.command == Command::CopyPassword) response.payload.append(entry->password);
                    else response.payload.append(entry->login);
                }
                else if (request.command == Command::Describe) {
                    response.entry_revision = entry_revision(*entry, *active);
                    response.payload.append("Site: "); append_terminal_line(response.payload, entry->site);
                    response.payload.append("Login: "); append_terminal_line(response.payload, entry->login);
                } else { append_terminal_line(response.payload, entry->login); append_terminal_line(response.payload, entry->password); }
            } else if (request.command == Command::List || request.command == Command::Search) {
                if (request.table) {
                    render_table(response.payload, vault, request.command == Command::Search ? request.site : "", request.columns);
                    response.flags = static_cast<unsigned>(vault.records().size());
                    if (!request.scope.empty()) {
                        if (snapshots_.size() >= 64 && !snapshots_.count(request.scope)) {
                            auto oldest = std::min_element(snapshots_.begin(), snapshots_.end(),
                                [](const auto& a, const auto& b) { return a.second.used < b.second.used; });
                            snapshots_.erase(oldest);
                        }
                        auto& snapshot = snapshots_[request.scope];
                        const auto token = snapshot.token && snapshot.stamp == data.stamp ? snapshot.token :
                            snapshot.pending_token && snapshot.pending_stamp == data.stamp ? snapshot.pending_token : nonce();
                        snapshot.pending_stamp = data.stamp; snapshot.pending_since = snapshot.used = Clock::now();
                        snapshot.pending_token = token; response.selection = token;
                    }
                } else for (const auto& site : vault.search_sites(request.command == Command::Search ? request.site : ""))
                    append_line(response.payload, site);
            } else if (request.command == Command::Unlock) {
                response.auth_epoch = auth_epoch_;
            } else if (request.command == Command::All || request.command == Command::Export) {
                response.payload = vault.dump_json();
            } else throw std::runtime_error("unknown vault operation");
        }
        completed_stamp = data.stamp;
        authorized_epoch = epoch_;
        if (!copying) {
            if (response.result == Result::Ok && request.timeout) {
                if (candidate) key_ = std::move(candidate);
                stamp_ = data.stamp; session_timeout_ = request.timeout;
                deadline_ = Clock::now() + std::chrono::seconds(request.timeout);
            } else if (!request.timeout || response.result != Result::Ok) invalidate_locked();
            if (request.command == Command::Unlock) response.ticket = request.timeout ? epoch_ : 0;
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
            stamp_ = completed_stamp; session_timeout_ = request.timeout;
            deadline_ = Clock::now() + std::chrono::seconds(request.timeout);
        }
    }
    return response;
}
