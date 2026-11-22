#pragma once
#include "entry.hpp"
#include <vector>
#include <string>
#include <cstddef>

class Vault {
public:
    static constexpr std::size_t MAX_ENTRIES = 10000;
    void parse_json(SecretBytes& json);
    SecretBytes dump_json() const;
    void add(const Entry& e);
    bool update(const Entry& e);
    bool remove(const std::string& site);
    const Entry* find(const std::string& site) const;
    std::vector<std::string> search_sites(const std::string& q) const;
    const std::vector<Entry>& records() const { return entries; }
private:
    std::vector<Entry> entries;
};
