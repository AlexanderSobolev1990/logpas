#include "vault.hpp"
#include "text.hpp"
#include <boost/property_tree/json_parser/detail/read.hpp>
#include <set>
#include <stdexcept>

namespace {
bool valid_utf8(SecretView value) {
    for (size_t i = 0; i < value.size();) {
        if (static_cast<unsigned char>(value.data()[i]) < 128) { ++i; continue; }
        const auto point = decode_utf8(value, i);
        if (!point.valid) return false;
        i += point.size;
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
    for (const auto field : {SecretView(e.site), SecretView(e.login), SecretView(e.password)})
        if (!valid_utf8(field)) throw std::runtime_error("site, login and entry password must contain valid UTF-8");
}

// Reuse Boost's JSON grammar and Unicode decoder, but never build a PropertyTree
// or decode a password into std::string. Every token grows in locked, wiping
// memory and partially parsed records clean themselves up on all error paths.
class JsonCallbacks {
public:
    using char_type = char;
    std::vector<Entry> entries;
    void on_begin_object() {
        if (phase_ == Phase::Start) phase_ = Phase::RootKey;
        else if (phase_ == Phase::Entries) {
            if (entries.size() >= Vault::MAX_ENTRIES) throw std::runtime_error("vault exceeds 10000 records");
            entry_ = Entry{}; fields_ = 0; phase_ = Phase::EntryKey;
        } else invalid();
    }
    void on_end_object() {
        if (phase_ == Phase::RootKey && root_field_) phase_ = Phase::Done;
        else if (phase_ == Phase::EntryKey) {
            if (fields_ != 7) throw std::runtime_error("entry requires site, login and password");
            validate(entry_);
            if (!sites_.insert(entry_.site).second) throw std::runtime_error("duplicate site");
            entries.push_back(std::move(entry_)); phase_ = Phase::Entries;
        } else invalid();
    }
    void on_begin_array() {
        if (phase_ != Phase::RootValue) invalid();
        phase_ = Phase::Entries;
    }
    void on_end_array() {
        if (phase_ != Phase::Entries) invalid();
        phase_ = Phase::RootKey;
    }
    void on_begin_string() {
        if (phase_ != Phase::RootKey && phase_ != Phase::EntryKey &&
            phase_ != Phase::RootValue && phase_ != Phase::EntryValue) invalid();
        current_token().clear();
        if (phase_ == Phase::EntryValue && field_ == 4) entry_.password.reserve(64);
    }
    template<class Range> void on_code_units(Range value) {
        const size_t size = static_cast<size_t>(std::distance(value.begin(), value.end()));
        check_size(size);
        if (size) current_token().append(&*value.begin(), size);
    }
    void on_code_unit(char value) { check_size(1); current_token().push_back(value); }
    void on_end_string() {
        const bool password = phase_ == Phase::EntryValue && field_ == 4;
        if (phase_ == Phase::RootKey) {
            if (root_field_ || !(token_ == "entries"))
                throw std::runtime_error("vault must contain exactly one entries field");
            root_field_ = true; phase_ = Phase::RootValue;
        } else if (phase_ == Phase::EntryKey) {
            field_ = token_ == "site" ? 1u : token_ == "login" ? 2u : token_ == "password" ? 4u : 0u;
            if (!field_ || (fields_ & field_)) throw std::runtime_error("unknown, duplicate or nested entry field");
            fields_ |= field_; phase_ = Phase::EntryValue;
        } else if (phase_ == Phase::RootValue) {
            // Compatibility with the old empty PropertyTree array encoding.
            if (!token_.empty()) invalid();
            phase_ = Phase::RootKey;
        } else if (phase_ == Phase::EntryValue) {
            if (!password) (field_ == 1 ? entry_.site : entry_.login).assign(token_.data(), token_.size());
            phase_ = Phase::EntryKey;
        } else invalid();
        if (!password) token_.clear();
    }
    void on_null() { scalar("null"); }
    void on_boolean(bool value) { scalar(value ? "true" : "false"); }
    template<class Range> void on_number(Range value) {
        if (phase_ != Phase::EntryValue) invalid();
        on_begin_string(); on_code_units(value); on_end_string();
    }
    void on_begin_number() { if (phase_ != Phase::EntryValue) invalid(); on_begin_string(); }
    void on_digit(char value) { on_code_unit(value); }
    void on_end_number() { on_end_string(); }
    void finish() const { if (phase_ != Phase::Done) invalid(); }
private:
    enum class Phase { Start, RootKey, RootValue, Entries, EntryKey, EntryValue, Done };
    [[noreturn]] static void invalid() { throw std::runtime_error("invalid entries array or entry object"); }
    SecretBytes& current_token() { return phase_ == Phase::EntryValue && field_ == 4 ? entry_.password : token_; }
    const SecretBytes& current_token() const { return phase_ == Phase::EntryValue && field_ == 4 ? entry_.password : token_; }
    void check_size(size_t extra) const {
        const size_t limit = phase_ == Phase::EntryValue ? (field_ == 4 ? 65536 : 4096) :
            phase_ == Phase::RootValue ? 0 : 8;
        if (extra > limit || current_token().size() > limit - extra)
            throw std::runtime_error("vault field exceeds its size limit");
    }
    void scalar(const char* value) {
        if (phase_ != Phase::EntryValue) invalid();
        on_begin_string(); current_token().append(value, std::strlen(value)); on_end_string();
    }
    Phase phase_ = Phase::Start;
    bool root_field_ = false;
    unsigned fields_ = 0, field_ = 0;
    Entry entry_;
    SecretBytes token_;
    std::set<std::string> sites_;
};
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
    // commas and colons. Bound structural work before decoding any fields.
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
    JsonCallbacks callbacks;
    boost::property_tree::json_parser::detail::utf8_utf8_encoding encoding;
    boost::property_tree::json_parser::detail::read_json_internal(
        json.data(), json.data() + json.size(), encoding, callbacks, "");
    callbacks.finish();
    entries.swap(callbacks.entries);
}
SecretBytes Vault::dump_json() const {
    if (entries.size() > MAX_ENTRIES) throw std::runtime_error("vault exceeds 10000 records");
    if (entries.empty()) { SecretBytes empty; empty.append("{\"entries\":[]}\n", 15); return empty; }
    SecretBytes result;
    result.append("{\n    \"entries\": [\n");
    // Stream fields directly into locked, wiping memory without a second tree.
    for (size_t i = 0; i < entries.size(); ++i) {
        const auto& e = entries[i];
        result.append("        {\n            \"site\": "); append_json_string(result, e.site);
        result.append(",\n            \"login\": "); append_json_string(result, e.login);
        result.append(",\n            \"password\": "); append_json_string(result, e.password);
        result.append(i + 1 == entries.size() ? "\n        }\n" : "\n        },\n");
        if (result.size() > 32 * 1024 * 1024) throw std::runtime_error("invalid vault data size");
    }
    result.append("    ]\n}\n");
    if (result.size() > 32 * 1024 * 1024) throw std::runtime_error("invalid vault data size");
    return result;
}
