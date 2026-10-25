#include "cli.hpp"
#include "session.hpp"
#include "vault.hpp"
#include "generator.hpp"
#include "secure_input.hpp"
#include "io.hpp"
#include <boost/program_options.hpp>
#include <iostream>
#include <fstream>
#include <fcntl.h>
#include <sys/stat.h>
#include <cstdlib>

#ifndef LOGPAS_VERSION
#define LOGPAS_VERSION "unknown"
#endif

namespace {
int finish_output() {
    std::cout.flush();
    if (!std::cout) throw std::runtime_error("cannot write stdout");
    return EXIT_SUCCESS;
}
unsigned parse_timeout(const std::string& text) {
    if (text.empty() || text.find_first_not_of("0123456789") != std::string::npos)
        throw std::runtime_error("cache timeout must be between 0 and 3600 seconds");
    unsigned long value;
    try { value = std::stoul(text); }
    catch (...) { throw std::runtime_error("cache timeout must be between 0 and 3600 seconds"); }
    if (value > 3600) throw std::runtime_error("cache timeout must be between 0 and 3600 seconds");
    return static_cast<unsigned>(value);
}
void check_response(const Response& response) {
    if (response.result == Result::Error || response.result == Result::NeedAuth)
        throw std::runtime_error(response.message);
}
SecretBytes read_import(const std::string& path) {
    OwnedFd input(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    struct stat st{};
    if (input.get() < 0 || fstat(input.get(), &st) != 0 || !S_ISREG(st.st_mode))
        throw std::runtime_error("input must be a readable regular JSON file");
    constexpr size_t maximum = 32 * 1024 * 1024;
    if (st.st_size <= 0 || st.st_size > static_cast<off_t>(maximum)) throw std::runtime_error("invalid input JSON size");
    SecretBytes result;
    char bytes[4096];
    for (;;) {
        const ssize_t count = read(input.get(), bytes, sizeof(bytes));
        if (count < 0 && errno == EINTR) { check_interruption(); continue; }
        if (count < 0) { sodium_memzero(bytes, sizeof(bytes)); throw std::runtime_error("cannot read input JSON"); }
        if (!count) break;
        if (result.size() + static_cast<size_t>(count) > maximum) {
            sodium_memzero(bytes, sizeof(bytes)); throw std::runtime_error("input JSON exceeds 32 MiB");
        }
        result.append(bytes, static_cast<size_t>(count)); sodium_memzero(bytes, sizeof(bytes));
    }
    return result;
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
        "Show 'login' and 'password' for specified 'site' (control characters escaped).\n"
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
        return finish_output();
    }
    const std::pair<const char*, Command> operations[] = {
        {"init", Command::Init}, {"recover", Command::ValidateBackup}, {"passwd", Command::ChangePassword},
        {"lock", Command::Lock}, {"enc", Command::Import}, {"dec", Command::Export},
        {"add", Command::Add}, {"upd", Command::Update}, {"del", Command::Delete}, {"show", Command::Show},
        {"cp", Command::CopyPassword}, {"cl", Command::CopyLogin}, {"srch", Command::Search},
        {"all", Command::All}, {"list", Command::List}
    };
    unsigned commands = (vm.count("gen") ? 1 : 0) + (vm.count("ver") ? 1 : 0);
    Request request;
    for (const auto& operation : operations) if (vm.count(operation.first)) { ++commands; request.command = operation.second; }
    if (commands != 1) throw std::runtime_error("specify exactly one command (see --help)");
    if (vm.count("ver")) { std::cout << LOGPAS_VERSION << std::endl; return finish_output(); }
    if (vm.count("gen")) {
        const int length = vm["gen"].as<int>();
        if (length < 1 || length > 4096) throw std::runtime_error("password length must be between 1 and 4096");
        std::string generated = generate_password(static_cast<size_t>(length)); SecureStringGuard guard(generated);
        std::cout << generated << std::endl; return finish_output();
    }
    if (vm.count("add") || vm.count("upd")) {
        const auto& values = vm[vm.count("add") ? "add" : "upd"].as<std::vector<std::string>>();
        if (values.size() != 2 || values[0].empty() || values[1].empty()) throw std::runtime_error("need: nonempty site login");
        request.site = values[0]; request.login = values[1];
    }
    for (const char* name : {"del", "show", "cp", "cl", "srch"})
        if (vm.count(name)) request.site = vm[name].as<std::string>();
    ensure_storage(); remove_legacy_key_cache();
    if (request.command == Command::Lock) {
        auto response = session_request(request, false); check_response(response);
        std::cout << (response.message.empty() ? "vault locked" : response.message) << std::endl;
        return finish_output();
    }
    const char* setting = std::getenv("LOGPAS_CACHE_SECONDS");
    request.timeout = vm.count("no-cache") ? 0 :
        parse_timeout(vm.count("timeout") ? vm["timeout"].as<std::string>() : (setting ? setting : "120"));
    if (!request.timeout) {
        Request forget; forget.command = Command::Forget;
        auto response = session_request(forget, false); check_response(response);
    }
    Request query;
    auto info = session_request(query); check_response(info);
    PasswordInput input;
    request.ticket = request.command == Command::Init || requires_fresh_password(request.command) ||
        !request.timeout || !info.ticket ? info.auth_epoch : info.ticket;
    if (request.command == Command::Init) {
        if (info.flags & 1) throw std::runtime_error("vault already exists");
        if (info.flags & 2) throw std::runtime_error("backup exists; use --recover");
        request.new_password = input.twice("New master password: ", "Repeat new master password: ");
    } else if (request.command == Command::ValidateBackup) {
        if (!(info.flags & 2)) throw std::runtime_error("backup not found");
        request.password = input.read("Backup master password: "); request.authenticated = true;
        auto validation = session_request(request); check_response(validation);
        if (input.confirmation("Replace vault.enc with the validated backup? Type RESTORE: ") != "RESTORE")
            throw std::runtime_error("recovery cancelled");
        request.command = Command::Recover; request.ticket = validation.ticket; request.authenticated = false;
    } else {
        if (request.command == Command::Import) {
            request.json = read_import(vm["enc"].as<std::string>());
            Vault validation; validation.parse_json(request.json);
        } else if (!(info.flags & 1)) {
            if (info.flags & 2) throw std::runtime_error("vault missing; backup exists, use --recover");
            throw std::runtime_error("vault not found; create it with --init or import with --enc");
        }
        if ((info.flags & 1) && (requires_fresh_password(request.command) || !request.timeout || !info.ticket)) {
            request.password = input.read(request.command == Command::Import ? "Current master password: " : "Master password: ");
            request.authenticated = true;
        }
        if (request.command == Command::Delete) {
            std::cout << "WARNING: record will be permanently DELETED!" << std::endl;
            Password repeat = input.read("Repeat master password: ");
            if (!request.password.equals(repeat)) throw std::runtime_error("master password mismatch");
        }
        if (request.command == Command::Add || request.command == Command::Update)
            request.entry_password = input.twice("Entry password: ", "Repeat entry password: ");
        if (request.command == Command::ChangePassword || request.command == Command::Import)
            request.new_password = input.twice("New master password: ", "Repeat new master password: ");
    }
    Response response;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        response = session_request(request);
        if (response.result != Result::NeedAuth) break;
        if (request.command == Command::Recover) throw std::runtime_error("backup authorization expired or was locked; restart --recover");
        if (attempt == 2) break; // Never ask for a password that will not be sent.
        info = session_request(query); check_response(info);
        request.ticket = info.auth_epoch;
        if (request.command == Command::Init) {
            if (info.flags & 1) throw std::runtime_error("vault already exists");
            if (info.flags & 2) throw std::runtime_error("backup exists; use --recover");
        }
        if (request.command == Command::Import && !(info.flags & 1) && (info.flags & 2))
            throw std::runtime_error("backup exists; use --recover before importing");
        if (request.command == Command::Init || (request.command == Command::Import && !(info.flags & 1))) {
            request.password.clear(); request.authenticated = false;
            request.new_password = input.twice("New master password: ", "Repeat new master password: ");
        } else {
            request.password = input.read(request.command == Command::Import ? "Current master password: " :
                                             "Master password (session locked or expired): ");
            request.authenticated = true;
        }
    }
    check_response(response);
    if (request.command == Command::Export) {
        // Preserve the existing explicitly requested export behavior.
        const std::string path = storage_dir() + "/vault.json";
        std::ofstream output(path);
        if (!output.is_open()) throw std::runtime_error("cannot open export file: " + path);
        output.write(response.payload.data(), static_cast<std::streamsize>(response.payload.size()));
        if (!output) throw std::runtime_error("cannot write export file: " + path);
        output.flush();
        if (!output) throw std::runtime_error("cannot flush export file: " + path);
        output.close();
        if (output.fail()) throw std::runtime_error("cannot close export file: " + path);
    } else if (!response.payload.empty()) {
        std::cout.write(response.payload.data(), static_cast<std::streamsize>(response.payload.size()));
        std::cout.flush();
    }
    if (response.result == Result::DurabilityUncertain) {
        input.discard_pending();
        std::cerr << "warning: " << response.message << std::endl; return 3;
    }
    if (!response.message.empty()) std::cout << response.message << std::endl;
    return finish_output();
}
