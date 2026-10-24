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
}
int main() {
    if (sodium_init() < 0) return 1;
    try { roundtrips(); parser_mutations(); }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
    std::cout << "Core round-trips, authentication and 2000 parser mutations passed\n";
}
