#include "crypto.hpp"
#include "secure_memory.hpp"

#include <openssl/evp.h>
#include <sodium.h>
#include <limits>
#include <stdexcept>

class EvpCipherContext {
public:
    EvpCipherContext() : ctx(EVP_CIPHER_CTX_new()) {
        if (ctx == nullptr) {
            throw std::runtime_error("cannot create cipher context");
        }
    }

    ~EvpCipherContext() {
        EVP_CIPHER_CTX_free(ctx);
    }

    EvpCipherContext(const EvpCipherContext&) = delete;
    EvpCipherContext& operator=(const EvpCipherContext&) = delete;

    EVP_CIPHER_CTX* get() const { return ctx; }

private:
    EVP_CIPHER_CTX* ctx;
};

static void check_evp(int ok, const char* message) {
    if (ok != 1) {
        throw std::runtime_error(message);
    }
}

SecureKey derive_key(SecretView pass,
                                      const std::vector<unsigned char>& salt) {
    if (salt.size() != crypto_pwhash_SALTBYTES) throw std::runtime_error("invalid salt size");
    SecureKey key;
    key.allocate();
    if (crypto_pwhash(key.data(), key.size(), pass.data(), pass.size(),
                      salt.data(),
                      3, // LPASS01 stores no KDF profile: these values are part of its format.
                      268435456,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("key derivation failed");
    }
    return key;
}

std::vector<unsigned char> encrypt_data(SecretView data,
                                        const SecureKey& key,
                                        std::vector<unsigned char>& nonce,
                                        std::vector<unsigned char>& tag) {
    if (key.size() != 32) throw std::runtime_error("invalid encryption key size");
    if (data.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        throw std::runtime_error("input too large to encrypt");
    }

    EvpCipherContext ctx;
    nonce.resize(12);
    tag.resize(16);
    randombytes_buf(nonce.data(), nonce.size());

    std::vector<unsigned char> out(data.size() + 16);
    int len = 0, total = 0;

    check_evp(
        EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), NULL, NULL, NULL),
        "encrypt init failed"
    );
    check_evp(
        EVP_EncryptInit_ex(ctx.get(), NULL, NULL, key.data(), nonce.data()),
        "encrypt key setup failed"
    );
    check_evp(
        EVP_EncryptUpdate(
            ctx.get(),
            out.data(),
            &len,
            reinterpret_cast<const unsigned char*>(data.data()),
            static_cast<int>(data.size())
        ),
        "encrypt update failed"
    );
    total += len;
    check_evp(
        EVP_EncryptFinal_ex(ctx.get(), out.data() + total, &len),
        "encrypt final failed"
    );
    total += len;
    check_evp(
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()),
        "encrypt tag failed"
    );

    out.resize(total);
    return out;
}

SecretBytes decrypt_data(const std::vector<unsigned char>& cipher,
                         const SecureKey& key,
                         const std::vector<unsigned char>& nonce,
                         const std::vector<unsigned char>& tag) {
    if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16)
        throw std::runtime_error("invalid decryption parameters");
    if (cipher.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        throw std::runtime_error("input too large to decrypt");
    }

    EvpCipherContext ctx;
    std::vector<unsigned char> out(cipher.size() + 16);
    SecureBufferGuard out_guard(out);
    int len = 0, total = 0;

    check_evp(
        EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), NULL, NULL, NULL),
        "decrypt init failed"
    );
    check_evp(
        EVP_DecryptInit_ex(ctx.get(), NULL, NULL, key.data(), nonce.data()),
        "decrypt key setup failed"
    );
    check_evp(
        EVP_DecryptUpdate(
            ctx.get(),
            out.data(),
            &len,
            cipher.data(),
            static_cast<int>(cipher.size())
        ),
        "decrypt update failed"
    );
    total += len;

    check_evp(
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16,
                            const_cast<unsigned char*>(tag.data())),
        "decrypt tag setup failed"
    );

    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &len) <= 0) {
        throw std::runtime_error("bad password or corrupted vault");
    }

    total += len;

    SecretBytes plain;
    plain.append(reinterpret_cast<char*>(out.data()), static_cast<size_t>(total));
    secure_clear(out);
    return plain;
}
