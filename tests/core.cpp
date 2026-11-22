#include "vault.hpp"
#include "crypto.hpp"
#include <iostream>
#include <random>
#include <stdexcept>

namespace {
void require(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
SecretBytes bytes(const std::string& text) { SecretBytes result; result.append(text); return result; }
void roundtrips() {
    Vault empty;
    auto plain = empty.dump_json();
    Vault parsed; parsed.parse_json(plain);
    require(parsed.search_sites("").empty(), "empty vault did not round-trip");
    Vault vault;
    vault.add({"почта.example", "user@example", "quotes \" backslash \\ newline\n\tsecret"});
    plain = vault.dump_json(); parsed.parse_json(plain);
    const auto* entry = parsed.find("почта.example");
    require(entry && entry->password == "quotes \" backslash \\ newline\n\tsecret", "escaped fields did not round-trip");
    SecureKey key; key.allocate();
    std::vector<unsigned char> nonce, tag;
    auto cipher = encrypt_data(plain, key, nonce, tag);
    auto decrypted = decrypt_data(cipher, key, nonce, tag);
    require(decrypted.size() == plain.size() && sodium_memcmp(decrypted.data(), plain.data(), plain.size()) == 0, "AES-GCM round-trip failed");
    for (unsigned part = 0; part < 3; ++part) {
        auto bad_cipher = cipher, bad_nonce = nonce, bad_tag = tag;
        (part == 0 ? bad_cipher : (part == 1 ? bad_nonce : bad_tag))[0] ^= 1;
        bool rejected = false;
        try { auto ignored = decrypt_data(bad_cipher, key, bad_nonce, bad_tag); }
        catch (const std::exception&) { rejected = true; }
        require(rejected, "corruption was not authenticated");
    }
}
void utf8_fields() {
    const std::vector<std::string> invalid = {
        "\x80", "\xff", "\xc0\xaf", "\xc1\xbf", "\xc2", "\xe2\x82", "\xf0\x9f\x92",
        "\xe2\x28\xa1", "\xe0\x80\xaf", "\xed\xa0\x80", "\xed\xbf\xbf",
        "\xf0\x80\x80\xaf", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80"
    };
    for (const auto& value : invalid) {
        for (unsigned field = 0; field < 3; ++field) {
            Vault vault;
            vault.add({"original", "user", "secret"});
            Entry entry{"new-site", "user", "secret"};
            (field == 0 ? entry.site : field == 1 ? entry.login : entry.password) = value;
            bool rejected = false;
            try { vault.add(entry); } catch (const std::exception&) { rejected = true; }
            require(rejected, "invalid UTF-8 add was accepted");
            if (field != 0) entry.site = "original";
            rejected = false;
            try { vault.update(entry); } catch (const std::exception&) { rejected = true; }
            require(rejected, "invalid UTF-8 update was accepted");
            const char* keys[] = {"site", "login", "password"};
            std::string document = "{\"entries\":[{\"site\":\"a\",\"login\":\"u\",\"password\":\"p\"}]}";
            const auto prefix = std::string("\"") + keys[field] + "\":\"";
            const auto position = document.find(prefix) + prefix.size();
            document.replace(position, 1, value);
            auto json = bytes(document);
            rejected = false;
            try { vault.parse_json(json); } catch (const std::exception&) { rejected = true; }
            require(rejected, "invalid UTF-8 import was accepted");
            auto plain = vault.dump_json();
            Vault again; again.parse_json(plain);
            require(again.search_sites("") == std::vector<std::string>{"original"} &&
                    again.find("original")->password == "secret", "rejected UTF-8 changed the vault");
        }
    }
    for (const auto& value : std::vector<std::string>{"\xc2\x80", "\xdf\xbf", "\xe0\xa0\x80", "\xed\x9f\xbf",
            "\xee\x80\x80", "\xef\xbf\xbf", "\xf0\x90\x80\x80", "\xf4\x8f\xbf\xbf", std::string("a\0b", 3)}) {
        Vault vault; vault.add({"valid", "user", value});
        auto plain = vault.dump_json();
        Vault again; again.parse_json(plain);
        require(again.find("valid")->password == value, "valid UTF-8 bytes changed in round-trip");
    }
}
void parser_mutations() {
    const std::string seed = "{\"entries\":[{\"site\":\"a\",\"login\":\"u\",\"password\":\"synthetic\"}]}";
    std::mt19937 random(20261024);
    for (unsigned i = 0; i < 2000; ++i) {
        std::string input = seed;
        for (unsigned change = 0, count = 1 + random() % 8; change < count; ++change) {
            const size_t position = random() % (input.size() + 1);
            if (position == input.size()) input.push_back(static_cast<char>(random() & 255));
            else input[position] = static_cast<char>(random() & 255);
        }
        auto plain = bytes(input);
        Vault vault;
        try { vault.parse_json(plain); }
        catch (const std::exception&) { continue; }
        auto canonical = vault.dump_json();
        Vault again; again.parse_json(canonical);
    }
    auto deep = bytes("{\"entries\":" + std::string(10000, '[') + std::string(10000, ']') + "}");
    bool rejected = false;
    try { Vault vault; vault.parse_json(deep); } catch (const std::exception&) { rejected = true; }
    require(rejected, "deep nesting was not bounded");
}
void container_types() {
    const std::vector<std::string> invalid = {
        "{\"entries\":{}}", "{\"entries\":{\"\":{\"site\":\"s\",\"login\":\"u\",\"password\":\"p\"}}}",
        "{\"entries\":[[]]}", "{\"entries\":[{\"site\":{},\"login\":\"u\",\"password\":\"p\"}]}",
        "[{\"entries\":[]}]", "{\"entries\":[{\"\":\"s\",\"\":\"u\",\"\":\"p\"}]}"
    };
    Vault vault; vault.add({"original", "user", "secret"});
    for (const auto& input : invalid) {
        auto json = bytes(input);
        bool rejected = false;
        try { vault.parse_json(json); } catch (const std::exception&) { rejected = true; }
        require(rejected, "JSON container type confusion was accepted");
        require(vault.search_sites("") == std::vector<std::string>{"original"}, "rejected JSON changed the vault");
    }
    for (const auto& input : {"{\"entries\":[]}", "{\"entries\":\"\"}", "{\"ent\\u0072ies\":[]}"}) {
        auto json = bytes(input); vault.parse_json(json);
        require(vault.search_sites("").empty(), "valid empty/legacy JSON was rejected");
    }
}
}
int main() {
    if (sodium_init() < 0) return 1;
    try { roundtrips(); utf8_fields(); parser_mutations(); container_types(); }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
    std::cout << "Core round-trips, UTF-8 validation, authentication and 2000 parser mutations passed\n";
}
