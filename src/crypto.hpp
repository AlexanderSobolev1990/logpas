#pragma once
#include <vector>
#include <string>
#include "secure_memory.hpp"

SecureKey derive_key(SecretView pass,
                                      const std::vector<unsigned char>& salt);

std::vector<unsigned char> encrypt_data(SecretView data,
                                        const SecureKey& key,
                                        std::vector<unsigned char>& nonce,
                                        std::vector<unsigned char>& tag);

SecretBytes decrypt_data(const std::vector<unsigned char>& cipher,
                         const SecureKey& key,
                         const std::vector<unsigned char>& nonce,
                         const std::vector<unsigned char>& tag);
