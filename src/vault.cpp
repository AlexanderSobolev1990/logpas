#include "vault.hpp"
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <set>
#include <streambuf>
#include <stdexcept>

namespace {
void wipe_tree(boost::property_tree::ptree& tree) {
    for (auto& item : tree) wipe_tree(item.second);
    secure_clear(tree.data());
}
struct TreeGuard {
    boost::property_tree::ptree& tree;
    ~TreeGuard() { wipe_tree(tree); }
};
class InputBuffer : public std::streambuf {
public:
    explicit InputBuffer(SecretBytes& data) {
        if (!data.empty()) setg(data.mutable_data(), data.mutable_data(), data.mutable_data() + data.size());
    }
};
class OutputBuffer : public std::streambuf {
public:
    explicit OutputBuffer(SecretBytes& data) : data_(data) {}
protected:
    int_type overflow(int_type c) override {
        if (!traits_type::eq_int_type(c, traits_type::eof())) data_.push_back(traits_type::to_char_type(c));
        return traits_type::not_eof(c);
    }
    std::streamsize xsputn(const char* data, std::streamsize size) override {
        data_.append(data, static_cast<size_t>(size)); return size;
    }
private:
    SecretBytes& data_;
};
bool valid_utf8(const std::string& value) {
    for (size_t i = 0; i < value.size();) {
        const auto lead = static_cast<unsigned char>(value[i]);
        if (lead < 0x80) { ++i; continue; }
        const size_t length = lead >= 0xc2 && lead <= 0xdf ? 2 :
            lead >= 0xe0 && lead <= 0xef ? 3 : lead >= 0xf0 && lead <= 0xf4 ? 4 : 0;
        if (!length || length > value.size() - i) return false;
        for (size_t j = 1; j < length; ++j)
            if ((static_cast<unsigned char>(value[i + j]) & 0xc0) != 0x80) return false;
        const auto second = static_cast<unsigned char>(value[i + 1]);
        // Reject overlong encodings, surrogates and values above U+10FFFF.
        if ((lead == 0xe0 && second < 0xa0) || (lead == 0xed && second >= 0xa0) ||
            (lead == 0xf0 && second < 0x90) || (lead == 0xf4 && second >= 0x90)) return false;
        i += length;
    }
    return true;
}
void validate(const Entry& e) {
    if (e.site.size() > 4096 || e.login.size() > 4096 || e.password.size() > 65536)
        throw std::runtime_error("vault field exceeds its size limit");
    for (const auto* field : {&e.site, &e.login})
        for (unsigned char c : *field)
            if (c < 32 || c == 127) throw std::runtime_error("site and login must not contain control characters");
    if (e.site.empty() || e.login.empty() || e.password.empty())
        throw std::runtime_error("site, login and password must not be empty");
    for (const auto* field : {&e.site, &e.login, &e.password})
        if (!valid_utf8(*field)) throw std::runtime_error("site, login and entry password must contain valid UTF-8");
}
}
void Vault::add(const Entry& e) {
    validate(e);
    if (find(e.site)) throw std::runtime_error("duplicate site");
    if (entries.size() >= MAX_ENTRIES) throw std::runtime_error("vault exceeds 10000 records");
    entries.push_back(e);
}
bool Vault::update(const Entry& e) {
    validate(e);
    for (auto& x : entries) if (x.site == e.site) { x = e; return true; }
    return false;
}
bool Vault::remove(const std::string& site) {
    for (auto it = entries.begin(); it != entries.end(); ++it)
        if (it->site == site) { entries.erase(it); return true; }
    return false;
}
const Entry* Vault::find(const std::string& site) const {
    for (const auto& e : entries) if (e.site == site) return &e;
    return nullptr;
}
std::vector<std::string> Vault::search_sites(const std::string& q) const {
    std::vector<std::string> result;
    for (const auto& e : entries) if (e.site.find(q) != std::string::npos) result.push_back(e.site);
    return result;
}
void Vault::parse_json(SecretBytes& json) {
    if (json.empty() || json.size() > 32 * 1024 * 1024) throw std::runtime_error("invalid input JSON size");
    unsigned depth = 0;
    // A nonempty valid vault with N records has 7*N+2 opening delimiters,
    // commas and colons. Bound the tree's breadth before PropertyTree allocates
    // nodes; a few MiB of empty objects must not consume hundreds of MiB.
    size_t elements = 0;
    constexpr size_t element_budget = 7 * MAX_ENTRIES + 2;
    bool quoted = false, escaped = false;
    for (size_t i = 0; i < json.size(); ++i) {
        const char c = json.data()[i];
        if (quoted) {
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') quoted = false;
        } else if (c == '"') quoted = true;
        else {
            if ((c == '{' || c == '[' || c == ',' || c == ':') && ++elements > element_budget)
                throw std::runtime_error("JSON structure exceeds the 10000 records budget");
            if (c == '{' || c == '[') {
                if (++depth > 16) throw std::runtime_error("JSON nesting exceeds 16 levels");
            } else if (c == '}' || c == ']') {
                if (!depth) throw std::runtime_error("unbalanced JSON nesting");
                --depth;
            }
        }
    }
    boost::property_tree::ptree root;
    TreeGuard guard{root};
    InputBuffer buffer(json);
    std::istream input(&buffer);
    boost::property_tree::read_json(input, root);
    std::vector<Entry> parsed;
    std::set<std::string> sites;
    if (root.size() != 1 || root.front().first != "entries")
        throw std::runtime_error("vault must contain exactly one entries field");
    const auto& array = root.get_child("entries");
    if (array.size() > MAX_ENTRIES) throw std::runtime_error("vault exceeds 10000 records");
    // Older LOGPAS versions serialize an empty array as an empty string.
    if (!array.data().empty()) throw std::runtime_error("invalid entries array");
    for (const auto& item : array) {
        if (!item.first.empty()) throw std::runtime_error("invalid entries array");
        std::set<std::string> fields;
        for (const auto& field : item.second) {
            if ((field.first != "site" && field.first != "login" && field.first != "password") ||
                !fields.insert(field.first).second || !field.second.empty())
                throw std::runtime_error("unknown, duplicate or nested entry field");
        }
        if (fields.size() != 3) throw std::runtime_error("entry requires site, login and password");
        Entry e;
        e.site = item.second.get_child("site").data();
        e.login = item.second.get_child("login").data();
        e.password = item.second.get_child("password").data();
        validate(e);
        if (!sites.insert(e.site).second) throw std::runtime_error("duplicate site");
        parsed.push_back(e);
    }
    entries.swap(parsed);
}
SecretBytes Vault::dump_json() const {
    if (entries.size() > MAX_ENTRIES) throw std::runtime_error("vault exceeds 10000 records");
    if (entries.empty()) { SecretBytes empty; empty.append("{\"entries\":[]}\n", 15); return empty; }
    boost::property_tree::ptree root;
    TreeGuard guard{root};
    boost::property_tree::ptree array;
    TreeGuard array_guard{array};
    for (const auto& e : entries) {
        boost::property_tree::ptree item;
        TreeGuard item_guard{item};
        item.put("site", e.site); item.put("login", e.login); item.put("password", e.password);
        array.push_back(std::make_pair("", item));
    }
    root.add_child("entries", array);
    SecretBytes result;
    OutputBuffer buffer(result);
    std::ostream output(&buffer);
    try {
        boost::property_tree::write_json(output, root, true);
        if (!output.good()) throw std::runtime_error("json serialization failed");
    } catch (...) { result.clear(); throw; }
    return result;
}
