#pragma once
#include <array>
#include <string>
#include <vector>

using VaultStamp = std::array<unsigned char, 32>;
struct VaultData {
    std::vector<unsigned char> salt, nonce, tag, cipher;
    VaultStamp stamp{};
};
std::string storage_dir();
void ensure_storage();
bool vault_exists(bool backup = false);
VaultStamp current_vault_stamp(bool backup = false);
std::vector<unsigned char> make_salt();
void remove_legacy_key_cache();

// Hold across the complete read/change/write transaction. The file helpers
// deliberately do not acquire another flock on a separate descriptor.
class VaultLock {
public:
    explicit VaultLock(bool exclusive, int client_fd = -1);
    ~VaultLock();
    VaultLock(const VaultLock&) = delete;
    VaultLock& operator=(const VaultLock&) = delete;
private:
    int fd_ = -1;
};
enum class SaveResult { Durable, DurabilityUncertain };

// Only this object can write a snapshot, and it owns the transaction lock.
class VaultTransaction {
public:
    explicit VaultTransaction(bool exclusive, bool backup = false, int client_fd = -1);
    bool exists() const { return exists_; }
    const VaultData& data() const { return data_; }
    SaveResult save(VaultData& data, bool keep_backup = true, const VaultData* replacement_backup = nullptr);
    SaveResult purge_backup();
private:
    VaultLock lock_;
    int client_fd_;
    bool exclusive_, exists_;
    VaultData data_;
};
