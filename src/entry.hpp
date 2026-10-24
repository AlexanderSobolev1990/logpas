#pragma once
#include <string>
#include "secure_memory.hpp"

struct Entry {
    std::string site;
    std::string login;
    std::string password;

    Entry() = default;
    Entry(const std::string& s, const std::string& l, const std::string& p)
        : site(s), login(l), password(p) {}
    Entry(const Entry&) = default;
    Entry& operator=(const Entry& other) {
        if (this != &other) {
            clear(); site = other.site; login = other.login; password = other.password;
        }
        return *this;
    }
    ~Entry() { clear(); }
    void clear() { secure_clear(site); secure_clear(login); secure_clear(password); }
};
