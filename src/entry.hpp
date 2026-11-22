#pragma once
#include <string>
#include "secure_memory.hpp"

struct Entry {
    std::string site;
    std::string login;
    SecretBytes password;

    Entry() = default;
    Entry(const std::string& s, const std::string& l, SecretView p)
        : site(s), login(l) { password.append(p.data(), p.size()); }
    Entry(const Entry& other) : Entry(other.site, other.login, other.password) {}
    Entry(Entry&&) noexcept = default;
    Entry& operator=(Entry&& other) noexcept {
        if (this != &other) {
            clear(); site = std::move(other.site); login = std::move(other.login); password = std::move(other.password);
        }
        return *this;
    }
    Entry& operator=(const Entry& other) {
        if (this != &other) {
            Entry copy(other);
            *this = std::move(copy);
        }
        return *this;
    }
    ~Entry() { clear(); }
    void clear() { secure_clear(site); secure_clear(login); password.clear(); }
};
