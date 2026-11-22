#include "generator.hpp"
#include <sodium.h>
#include <stdexcept>

SecretBytes generate_password(size_t len) {
    if (len < 1 || len > 4096) throw std::runtime_error("password length must be between 1 and 4096");
    const char chars[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_-+=";
    SecretBytes out;
    out.resize(len);
    for (size_t i = 0; i < len; ++i)
        out.mutable_data()[i] = chars[randombytes_uniform(sizeof(chars) - 1)];
    return out;
}
