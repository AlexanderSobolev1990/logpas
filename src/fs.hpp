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
VaultStamp current_vault_stamp();
std::vector<unsigned char> make_salt();
void remove_legacy_key_cache();

// Hold across the complete read/change/write transaction. The file helpers
// deliberately do not acquire another flock on a separate descriptor.
class VaultLock {
public:
    explicit VaultLock(bool exclusive);
    ~VaultLock();
    VaultLock(const VaultLock&) = delete;
    VaultLock& operator=(const VaultLock&) = delete;
private:
    int fd_ = -1;
};
bool read_vault(VaultData& data, bool backup = false);
void write_vault(const VaultData& data, bool keep_backup = true);
