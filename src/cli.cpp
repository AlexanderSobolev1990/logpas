#include "cli.hpp"
#include "vault.hpp"
#include "generator.hpp"
#include "secure_input.hpp"
#include "secure_memory.hpp"
#include "fs.hpp"
#include "crypto.hpp"
#include "session.hpp"
#include <boost/program_options.hpp>
#include <iostream>
#include <fstream>
#include <iterator>
#include <cstdlib>
#include <stdexcept>

#ifndef LOGPAS_VERSION
#define LOGPAS_VERSION "unknown"
#endif

namespace {
std::string read_secret_twice(const std::string& first, const std::string& second) {
    std::string value = read_password(first);
    try {
        std::string repeat = read_password(second);
        SecureStringGuard guard(repeat);
        if (value.empty()) throw std::runtime_error("password must not be empty");
        if (value.size() != repeat.size() || sodium_memcmp(value.data(), repeat.data(), value.size()) != 0)
            throw std::runtime_error("password mismatch");
    } catch (...) { secure_clear(value); throw; }
    return value;
}
unsigned parse_timeout(const std::string& text) {
    if (text.empty() || text.find_first_not_of("0123456789") != std::string::npos)
        throw std::runtime_error("cache timeout must be between 0 and 3600 seconds");
    size_t end = 0;
    unsigned long value;
    try { value = std::stoul(text, &end); }
    catch (...) { throw std::runtime_error("cache timeout must be between 0 and 3600 seconds"); }
    if (end != text.size() || value > 3600) throw std::runtime_error("cache timeout must be between 0 and 3600 seconds");
    return static_cast<unsigned>(value);
}
void cache_key(const VaultData& data, const SecureKey& key, unsigned timeout, std::uint64_t generation = 0) {
    if (!timeout) return;
    try { session_store_key(data.stamp, key, timeout, generation); }
    catch (const std::exception& e) { std::cerr << "warning: session was not cached: " << e.what() << '\n'; }
}
bool cached_key(const VaultStamp& stamp, SecureKey& key, std::uint64_t& generation) {
    key.reset(); generation = 0;
    try { return session_get_key(stamp, key, generation); }
    catch (const std::exception& e) {
        key.reset(); generation = 0;
        std::cerr << "warning: session cache unavailable: " << e.what() << '\n';
        return false;
    }
}
void clear_session_after_write() {
    // A completed disk transaction must not be reported as failed because a
    // disappearing daemon could not acknowledge cache/clipboard cleanup.
    try { session_lock(); }
    catch (const std::exception& e) { std::cerr << "warning: session cleanup failed: " << e.what() << '\n'; }
}
void encrypt_vault(const Vault& vault, VaultData& data, const SecureKey& key, bool backup = true) {
    std::string plain = vault.dump_json();
    SecureStringGuard guard(plain);
    data.cipher = encrypt_data(plain, key, data.nonce, data.tag);
    check_interruption();
    write_vault(data, backup);
    data.stamp = current_vault_stamp();
}
void decrypt_vault(Vault& vault, const VaultData& data, const SecureKey& key) {
    std::string plain = decrypt_data(data.cipher, key, data.nonce, data.tag);
    SecureStringGuard guard(plain);
    vault.parse_json(plain);
}
}

int run_cli(int argc, char** argv) {
    namespace po = boost::program_options;
    po::options_description desc("Options", 220);
    desc.add_options()
    (
        "help",
        "Show help"
    )
    (
        "ver",
        "Show version"
    )
    (
        "add",
        po::value<std::vector<std::string>>()->multitoken(),
        "Add new 'site' and 'login', 'password' will be requested securely.\n"
        "Usage:\n"
        "   logpas --add <site> <login>"
    )
    (
        "show",
        po::value<std::string>(),
        "Show 'login' and 'password' for specified 'site'.\n"
        "Usage:\n"
        "   logpas --show <site>"
    )
    (
        "cp",
        po::value<std::string>(),
        "Copy 'password' for specified 'site' to clipboard.\n"
        "Note: clipboard will be cleared in 60 sec.\n"
        "Usage:\n"
        "   logpas --cp <site>"
    )
    (
        "cl",
        po::value<std::string>(),
        "Copy 'login' for specified 'site' to clipboard.\n"
        "Note: clipboard will be cleared in 60 sec.\n"
        "Usage:\n"
        "   logpas --cl <site>"
    )
    (
        "srch",
        po::value<std::string>(),
        "Search by 'site' field (partial match)"
    )
    (
        "del",
        po::value<std::string>(),
        "DELETE 'site' record.\n"
        "Usage:\n"
        "   logpas --del <site>"
    )
    (
        "upd",
        po::value<std::vector<std::string>>()->multitoken(),
        "Update 'login' and 'password' for existing 'site', 'password' will be requested securely.\n"
        "Usage:\n"
        "   logpas --upd <site> <login>"
    )
    (
        "dec",
        "Decrypt ~/.logpas/vault.enc and save it to ~/.logpas/vault.json"
    )
    (
        "enc",
        po::value<std::string>(),
        "Encrypt specified JSON file to ~/.logpas/vault.enc with specifying new master-password.\n"
        "WARNING!!! Old vault.enc will be lost!"
    )
    (
        "all",
        "Show all records from ~/.logpas/vault.enc to terminal"
    )
    (
        "list",
        "Show all sites from ~/.logpas/vault.enc"
    )
    (
        "gen",
        po::value<int>(),
        "Generate password of specified length.\n"
        "Valid characters:\n"
        "   a-z A-Z 0-9 !@#$%^&*()_-+=\n"
        "Usage:\n"
        "   logpas --gen <length>"
    );

    desc.add_options()
        ("init", "Create a new vault; existing vaults and backups are preserved")
        ("recover", "Validate and restore vault.enc.bak after confirmation")
        ("passwd", "Change the master password")
        ("lock", "Forget the cached key and clear unchanged clipboard values")
        ("timeout", po::value<std::string>(), "Session idle timeout in seconds (0-3600, default: 120; 0 disables caching)")
        ("no-cache", "Require the master password and do not cache the session");
    const int style = po::command_line_style::default_style & ~po::command_line_style::allow_guessing;
    po::variables_map vm;
    po::store(po::command_line_parser(argc, argv).options(desc).style(style).run(), vm);
    po::notify(vm);
    if (vm.count("help") || argc == 1) {
        desc.print(std::cout, 20); std::cout << std::endl;
        return EXIT_SUCCESS;
    }
    unsigned commands = 0;
    for (const char* name : {"ver", "gen", "init", "recover", "passwd", "lock", "enc", "dec", "add", "upd", "del", "show", "cp", "cl", "srch", "all", "list"})
        commands += vm.count(name) ? 1 : 0;
    if (commands != 1) throw std::runtime_error("specify exactly one command (see --help)");
    if (vm.count("ver")) { std::cout << LOGPAS_VERSION << std::endl; return EXIT_SUCCESS; }
    if (vm.count("gen")) {
        const int length = vm["gen"].as<int>();
        if (length < 1 || length > 4096) throw std::runtime_error("password length must be between 1 and 4096");
        std::string generated = generate_password(static_cast<size_t>(length));
        SecureStringGuard guard(generated);
        std::cout << generated << std::endl; return EXIT_SUCCESS;
    }
    for (const char* name : {"add", "upd"}) {
        if (vm.count(name)) {
            const auto& values = vm[name].as<std::vector<std::string>>();
            if (values.size() != 2 || values[0].empty() || values[1].empty())
                throw std::runtime_error("need: nonempty site login");
        }
    }
    ensure_storage();
    remove_legacy_key_cache();
    if (vm.count("lock")) {
        session_lock(); std::cout << "vault locked" << std::endl; return EXIT_SUCCESS;
    }
    const char* setting = std::getenv("LOGPAS_CACHE_SECONDS");
    const unsigned timeout = vm.count("no-cache") ? 0 :
        parse_timeout(vm.count("timeout") ? vm["timeout"].as<std::string>() : (setting ? setting : "120"));
    if (!timeout) session_forget_key();

    if (vm.count("init")) {
        VaultLock lock(true);
        if (vault_exists()) throw std::runtime_error("vault already exists");
        if (vault_exists(true)) throw std::runtime_error("backup exists; use --recover instead of creating a new vault");
        std::string password = read_secret_twice("New master password: ", "Repeat new master password: ");
        SecureStringGuard guard(password);
        VaultData data; data.salt = make_salt();
        SecureKey key = derive_key(password, data.salt); secure_clear(password);
        Vault empty;
        encrypt_vault(empty, data, key);
        cache_key(data, key, timeout);
        std::cout << "vault initialized" << std::endl;
        return EXIT_SUCCESS;
    }
    if (vm.count("recover")) {
        VaultLock lock(true);
        VaultData data;
        if (!read_vault(data, true)) throw std::runtime_error("backup not found");
        std::string password = read_password("Backup master password: "); SecureStringGuard guard(password);
        SecureKey key = derive_key(password, data.salt); secure_clear(password);
        Vault backup; decrypt_vault(backup, data, key);
        if (read_confirmation("Replace vault.enc with the validated backup? Type RESTORE: ") != "RESTORE")
            throw std::runtime_error("recovery cancelled");
        check_interruption();
        write_vault(data, false); data.stamp = current_vault_stamp();
        clear_session_after_write(); cache_key(data, key, timeout);
        std::cout << "vault restored from backup" << std::endl;
        return EXIT_SUCCESS;
    }
    if (vm.count("enc")) {
        std::ifstream input(vm["enc"].as<std::string>());
        if (!input) throw std::runtime_error("cannot open input file");
        std::string json((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        SecureStringGuard json_guard(json);
        if (!input.eof() && input.fail()) throw std::runtime_error("cannot read input file");
        input.close();
        if (json.empty() || json.size() > 32 * 1024 * 1024) throw std::runtime_error("invalid input JSON size");
        Vault imported; imported.parse_json(json); secure_clear(json);
        VaultLock lock(true);
        if (vault_exists()) {
            VaultData previous; read_vault(previous);
            std::string old_password = read_password("Current master password: "); SecureStringGuard old_guard(old_password);
            SecureKey old_key = derive_key(old_password, previous.salt); secure_clear(old_password);
            Vault existing; decrypt_vault(existing, previous, old_key);
        } else if (vault_exists(true)) throw std::runtime_error("backup exists; use --recover before importing");
        std::string password = read_secret_twice("New master password: ", "Repeat new master password: ");
        SecureStringGuard guard(password);
        VaultData data; data.salt = make_salt();
        SecureKey key = derive_key(password, data.salt); secure_clear(password);
        encrypt_vault(imported, data, key);
        clear_session_after_write(); cache_key(data, key, timeout);
        return EXIT_SUCCESS;
    }

    const bool force_password = vm.count("del") || vm.count("dec") || vm.count("all") || vm.count("passwd");
    const bool mutating = vm.count("add") || vm.count("upd") || vm.count("del") || vm.count("passwd");
    SecureKey key;
    std::uint64_t generation = 0;
    VaultStamp cached_stamp{};
    {
        VaultLock lock(false);
        if (!vault_exists()) {
            if (vault_exists(true)) throw std::runtime_error("vault missing; backup exists, use --recover");
            throw std::runtime_error("vault not found; create it with --init or import with --enc");
        }
        cached_stamp = current_vault_stamp();
        if (timeout && !force_password) cached_key(cached_stamp, key, generation);
    }
    std::string password; SecureStringGuard password_guard(password);
    if (!key) password = read_password("Master password: ");
    if (vm.count("del")) {
        std::cout << "WARNING: record will be permanently DELETED!" << std::endl;
        std::string repeat = read_password("Repeat master password: "); SecureStringGuard repeat_guard(repeat);
        if (password.size() != repeat.size() || sodium_memcmp(password.data(), repeat.data(), password.size()) != 0)
            throw std::runtime_error("master password mismatch");
    }
    std::string entry_password; SecureStringGuard entry_guard(entry_password);
    if (vm.count("add") || vm.count("upd"))
        entry_password = read_secret_twice("Entry password: ", "Repeat entry password: ");
    std::string new_password; SecureStringGuard new_guard(new_password);
    if (vm.count("passwd")) new_password = read_secret_twice("New master password: ", "Repeat new master password: ");

    // Prompts precede the transaction, so an unattended terminal does not
    // block other writers. Reload under the lock before applying the change.
    VaultLock lock(mutating);
    VaultData data;
    if (!read_vault(data)) throw std::runtime_error("vault disappeared; use --recover if a backup is available");
    if (key && cached_stamp != data.stamp) {
        // Another LOGPAS command may already have saved the current version
        // and refreshed its session. Reuse that key before asking again.
        if (!cached_key(data.stamp, key, generation))
            password = read_password("Master password (vault changed): ");
    }
    if (!key) { key = derive_key(password, data.salt); secure_clear(password); }
    Vault vault; decrypt_vault(vault, data, key);
    if (vm.count("add") || vm.count("upd")) {
        const char* name = vm.count("add") ? "add" : "upd";
        const auto& args = vm[name].as<std::vector<std::string>>();
        Entry entry(args[0], args[1], entry_password); secure_clear(entry_password);
        if (vm.count("add")) vault.add(entry);
        else if (!vault.update(entry)) throw std::runtime_error("entry not found");
        encrypt_vault(vault, data, key);
    } else if (vm.count("del")) {
        if (!vault.remove(vm["del"].as<std::string>())) throw std::runtime_error("entry not found");
        encrypt_vault(vault, data, key);
    } else if (vm.count("passwd")) {
        data.salt = make_salt(); key = derive_key(new_password, data.salt); secure_clear(new_password);
        encrypt_vault(vault, data, key);
        clear_session_after_write();
        std::cout << "master password changed" << std::endl;
    } else if (vm.count("show") || vm.count("cp") || vm.count("cl")) {
        const char* name = vm.count("show") ? "show" : (vm.count("cp") ? "cp" : "cl");
        const Entry* entry = vault.find(vm[name].as<std::string>());
        if (!entry) throw std::runtime_error("entry not found");
        if (vm.count("show")) std::cout << entry->login << '\n' << entry->password << std::endl;
        else {
            session_copy(vm.count("cp") ? entry->password : entry->login);
            std::cout << (vm.count("cp") ? "password" : "login") << " copied to clipboard" << std::endl;
        }
    } else if (vm.count("list") || vm.count("srch")) {
        for (const auto& site : vault.search_sites(vm.count("srch") ? vm["srch"].as<std::string>() : ""))
            std::cout << site << std::endl;
    } else if (vm.count("all") || vm.count("dec")) {
        std::string plain = vault.dump_json(); SecureStringGuard plain_guard(plain);
        if (vm.count("all")) std::cout << plain << std::endl;
        else {
            std::ofstream out(storage_dir() + "/vault.json");
            out << plain;
        }
    }
    check_interruption();
    cache_key(data, key, timeout, generation);
    return EXIT_SUCCESS;
}
