#include "cli.hpp"
#include "session.hpp"
#include "vault.hpp"
#include "generator.hpp"
#include "secure_input.hpp"
#include "io.hpp"
#include "text.hpp"
#include <boost/program_options.hpp>
#include <iostream>
#include <fcntl.h>
#include <sys/stat.h>
#include <cstdlib>
#include <sys/ioctl.h>
#include <sstream>
#include <algorithm>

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
void publish_list(const Request& request, const Response& list) {
    if (request.scope.empty()) return;
    Request acknowledgement;
    acknowledgement.command = Command::PublishList;
    acknowledgement.scope = request.scope; acknowledgement.selection = list.selection;
    const auto response = session_request(acknowledgement, false);
    check_response(response);
    if (!list.selection || response.selection != list.selection)
        throw std::runtime_error("numbered list could not be remembered; run logpas again");
}
void write_export(SecretView data) {
    const std::string path = storage_dir() + "/vault.json";
    const auto fail = [&](const char* operation) {
        throw std::runtime_error(std::string("cannot ") + operation + " export file: " + path);
    };
    OwnedFd directory(open(storage_dir().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (directory.get() < 0) fail("open");
    struct stat destination{};
    if (fstatat(directory.get(), "vault.json", &destination, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(destination.st_mode) || destination.st_uid != getuid() ||
            destination.st_nlink != 1 || !(destination.st_mode & S_IWUSR)) fail("open");
    } else if (errno != ENOENT) fail("open");

    unsigned char random[16];
    randombytes_buf(random, sizeof(random));
    char suffix[33];
    sodium_bin2hex(suffix, sizeof(suffix), random, sizeof(random));
    const std::string name = std::string("vault.json.tmp.") + suffix;
    OwnedFd output(openat(directory.get(), name.c_str(),
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (output.get() < 0) fail("open");
    struct Cleanup {
        int directory;
        const std::string& name;
        ~Cleanup() { unlinkat(directory, name.c_str(), 0); }
    } cleanup{directory.get(), name};
    if (fchmod(output.get(), 0600) != 0) fail("open");
    size_t offset = 0;
    while (offset < data.size()) {
        check_interruption();
        const ssize_t count = write(output.get(), data.data() + offset, data.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) fail("write");
        offset += static_cast<size_t>(count);
    }
    // The editable plaintext export intentionally grants all permission bits,
    // independently of the caller's umask, once its contents are complete.
    if (fchmod(output.get(), 0777) != 0) fail("set permissions on");
    if (fsync(output.get()) != 0) fail("flush");
    try { output.finish(); } catch (...) { fail("close"); }
    check_interruption();
    // Replacing this directory entry never follows a symlink or changes the
    // contents of another hard link, even if the destination changed meanwhile.
    if (renameat(directory.get(), name.c_str(), directory.get(), "vault.json") != 0) fail("replace");
    if (fsync(directory.get()) != 0) fail("sync");
}
SecretBytes read_import(const std::string& path) {
    OwnedFd input(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    struct stat st{};
    if (input.get() < 0 || fstat(input.get(), &st) != 0 || !S_ISREG(st.st_mode))
        throw std::runtime_error("input must be a readable regular JSON file");
    constexpr size_t maximum = 32 * 1024 * 1024;
    if (st.st_size <= 0 || st.st_size > static_cast<off_t>(maximum)) throw std::runtime_error("invalid input JSON size");
    SecretBytes result;
    result.reserve(static_cast<size_t>(st.st_size));
    SecretBytes bytes;
    bytes.resize(4096);
    for (;;) {
        const ssize_t count = read(input.get(), bytes.mutable_data(), bytes.size());
        if (count < 0 && errno == EINTR) { check_interruption(); continue; }
        if (count < 0) throw std::runtime_error("cannot read input JSON");
        if (!count) break;
        if (result.size() + static_cast<size_t>(count) > maximum) {
            throw std::runtime_error("input JSON exceeds 32 MiB");
        }
        result.append(bytes.data(), static_cast<size_t>(count));
    }
    return result;
}
std::string selection_scope() {
    const auto parent = getppid();
    const std::string path = "/proc/" + std::to_string(parent) + "/stat";
    OwnedFd input(open(path.c_str(), O_RDONLY | O_CLOEXEC));
    char buffer[4096];
    const ssize_t count = input.get() < 0 ? -1 : read(input.get(), buffer, sizeof(buffer));
    if (count <= 0) return "";
    const std::string stat(buffer, static_cast<size_t>(count));
    const auto end = stat.rfind(')');
    if (end == std::string::npos) return "";
    std::istringstream fields(stat.substr(end + 1));
    std::string value;
    for (unsigned field = 3; field <= 22; ++field) if (!(fields >> value)) return "";
    return std::to_string(parent) + ":" + value;
}
bool numeric_selector(const std::string& value) {
    return !value.empty() && value.find_first_not_of("0123456789") == std::string::npos;
}
class CliSession {
public:
    explicit CliSession(Request& request) : request_(request) {
        query_.scope = request.scope;
        refresh(); request_.selection = info.selection;
    }
    PasswordInput input;
    Response info;
    bool no_cache() const { return !request_.inherit_timeout && !request_.timeout; }
    void refresh() { info = session_request(query_); check_response(info); }
    void authenticate(const std::string& prompt) {
        while (auth_attempts_) {
            --auth_attempts_;
            Request unlock;
            unlock.command = Command::Unlock; unlock.scope = request_.scope;
            unlock.timeout = request_.timeout; unlock.inherit_timeout = request_.inherit_timeout;
            unlock.ticket = info.auth_epoch; unlock.authenticated = true;
            unlock.password = input.read(prompt);
            auto response = session_request(unlock, true, no_cache());
            if (response.result == Result::NeedAuth) {
                if (!auth_attempts_) check_response(response);
                refresh(); continue;
            }
            check_response(response);
            request_.password = std::move(unlock.password);
            request_.authenticated = no_cache();
            request_.ticket = no_cache() ? response.auth_epoch : response.ticket;
            return;
        }
        throw std::runtime_error("authentication retry limit exceeded");
    }
    void unlock_if_needed() {
        refresh();
        if (!no_cache() && info.ticket) {
            request_.ticket = info.ticket; request_.authenticated = false;
        } else authenticate(request_.command == Command::Import ? "Current master password: " : "Master password: ");
    }
    Response perform(bool preserve_password = false) {
        for (unsigned attempt = 0; attempt < 3; ++attempt) {
            auto response = session_request(request_, true, preserve_password);
            if (response.result != Result::NeedAuth) { check_response(response); return response; }
            if (request_.command == Command::Recover)
                throw std::runtime_error("backup authorization expired or was locked; restart --recover");
            if (attempt == 2) check_response(response);
            refresh();
            if (request_.command == Command::Init || (request_.command == Command::Import && !(info.flags & 1))) {
                if (info.flags & 1) throw std::runtime_error("vault already exists");
                if (info.flags & 2) throw std::runtime_error("backup exists; use --recover");
                request_.ticket = info.auth_epoch; request_.authenticated = false; request_.password.clear();
                request_.new_password = input.twice("New master password: ", "Repeat new master password: ");
            } else {
                auth_attempts_ = std::min(auth_attempts_, 2u);
                authenticate(request_.command == Command::Import ? "Current master password: " : "Master password (session locked or expired): ");
            }
        }
        throw std::runtime_error("authentication retry limit exceeded");
    }
    Response describe() {
        const auto original = request_.command;
        request_.command = Command::Describe;
        try {
            auto response = perform(true);
            request_.command = original; request_.entry_revision = response.entry_revision;
            return response;
        }
        catch (...) { request_.command = original; throw; }
    }
private:
    Request& request_;
    Request query_;
    unsigned auth_attempts_ = 3;
};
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
        "Usage: logpas --add <site> <login>"
    )
    (
        "show",
        po::value<std::string>(),
        "Show login and password by site name or displayed number (control characters escaped).\n"
        "Usage: logpas --show <site-or-number>"
    )
    (
        "cp,p",
        po::value<std::string>()->implicit_value(""),
        "Copy password by site name or displayed number; omit the selector to choose interactively.\n"
        "Note: clipboard will be cleared in 60 sec.\n"
        "Usage: logpas -p [site-or-number] (or --cp); separate the selector with a space"
    )
    (
        "cl,l",
        po::value<std::string>()->implicit_value(""),
        "Copy login by site name or displayed number; omit the selector to choose interactively.\n"
        "Note: clipboard will be cleared in 60 sec.\n"
        "Usage: logpas -l [site-or-number] (or --cl); separate the selector with a space"
    )
    (
        "srch",
        po::value<std::string>(),
        "Search by 'site' field (partial match)"
    )
    (
        "del",
        po::value<std::string>(),
        "Delete a record by site name or displayed number, after confirmation.\n"
        "Usage: logpas --del <site-or-number>"
    )
    (
        "upd",
        po::value<std::vector<std::string>>()->multitoken(),
        "Update a record by site name or displayed number; omit fields to edit interactively.\n"
        "Usage: logpas --upd <site-or-number> [login]\n"
        "       logpas --upd <site-or-number> --login <login>\n"
        "       logpas --upd <site-or-number> --password"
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
        "Show the numbered site/login table (also the default command)"
    )
    (
        "gen",
        po::value<int>(),
        "Generate password of specified length.\n"
        "Valid characters:\n"
        "   a-z A-Z 0-9 !@#$%^&*()_-+=\n"
        "Usage: logpas --gen <length>"
    );

    desc.add_options()
        ("init", "Create a new vault; existing vaults and backups are preserved")
        ("recover", "Validate and restore vault.enc.bak after confirmation")
        ("passwd", "Change the master password")
        ("purge-backup", "Remove vault.enc.bak after authentication and explicit confirmation")
        ("lock", "Forget the cached key and clear unchanged clipboard values")
        ("status", "Show the remaining unlock time without extending it")
        ("timeout", po::value<std::string>(), "Set the session idle timeout (0-3600, default: 75; 0 disables caching)")
        ("no-cache", "Require the master password and do not cache the session")
        ("plain", "List site names without the numbered table")
        ("by-name", "Treat a numeric selector as an exact site name")
        ("login", po::value<std::string>(), "Change only the login with --upd")
        ("password", "Prompt for a new entry password with --upd");
    const int style = po::command_line_style::default_style & ~po::command_line_style::allow_guessing;
    const auto parsed = po::command_line_parser(argc, argv).options(desc).style(style).run();
    for (const auto& option : parsed.options) {
        if (option.position_key >= 0)
            throw std::runtime_error("unexpected positional argument (see --help)");
        // Boost accepts attached values for these optional-value options:
        // -lp would otherwise copy the login for the site named "p".
        if ((option.string_key == "cl" || option.string_key == "cp") && !option.original_tokens.empty()) {
            const auto& spelling = option.original_tokens.front();
            if (spelling.size() > 2 && spelling[0] == '-' && spelling[1] != '-')
                throw std::runtime_error("use a space after -l or -p (see --help)");
        }
    }
    po::variables_map vm;
    po::store(parsed, vm);
    po::notify(vm);
    if (vm.count("help")) {
        desc.print(std::cout, 20); std::cout << std::endl;
        return finish_output();
    }
    const std::pair<const char*, Command> operations[] = {
        {"init", Command::Init}, {"recover", Command::ValidateBackup}, {"passwd", Command::ChangePassword},
        {"lock", Command::Lock}, {"enc", Command::Import}, {"dec", Command::Export},
        {"add", Command::Add}, {"upd", Command::Update}, {"del", Command::Delete}, {"show", Command::Show},
        {"cp", Command::CopyPassword}, {"cl", Command::CopyLogin}, {"srch", Command::Search},
        {"all", Command::All}, {"list", Command::List}, {"status", Command::Status}, {"purge-backup", Command::PurgeBackup}
    };
    unsigned commands = (vm.count("gen") ? 1 : 0) + (vm.count("ver") ? 1 : 0);
    Request request;
    for (const auto& operation : operations) if (vm.count(operation.first)) { ++commands; request.command = operation.second; }
    if (!commands) { commands = 1; request.command = Command::List; }
    if (commands != 1) throw std::runtime_error("specify exactly one command (see --help)");
    if ((vm.count("login") || vm.count("password")) && request.command != Command::Update)
        throw std::runtime_error("--login and --password require --upd");
    if (vm.count("plain") && request.command != Command::List && request.command != Command::Search)
        throw std::runtime_error("--plain requires a list or search");
    if (vm.count("ver")) { std::cout << LOGPAS_VERSION << std::endl; return finish_output(); }
    if (vm.count("gen")) {
        const int length = vm["gen"].as<int>();
        if (length < 1 || length > 4096) throw std::runtime_error("password length must be between 1 and 4096");
        auto generated = generate_password(static_cast<size_t>(length));
        std::cout.write(generated.data(), static_cast<std::streamsize>(generated.size()));
        std::cout << std::endl; return finish_output();
    }
    bool edit_form = false;
    if (vm.count("add") || vm.count("upd")) {
        const auto& values = vm[vm.count("add") ? "add" : "upd"].as<std::vector<std::string>>();
        if (values.empty() || values.size() > 2 || values[0].empty()) throw std::runtime_error("need: nonempty site login");
        request.site = values[0];
        if (request.command == Command::Add || values.size() == 2) {
            if (values.size() != 2 || values[1].empty()) throw std::runtime_error("need: nonempty site login");
            if (vm.count("login") || vm.count("password")) throw std::runtime_error("use positional login or update flags, not both");
            request.login = values[1];
        } else {
            request.keep_login = !vm.count("login"); request.keep_password = !vm.count("password");
            if (vm.count("login")) {
                request.login = vm["login"].as<std::string>();
                if (request.login.empty()) throw std::runtime_error("login must not be empty");
            }
            edit_form = request.keep_login && request.keep_password;
            if (edit_form && !isatty(STDIN_FILENO)) throw std::runtime_error("specify --login or --password for a noninteractive update");
        }
    }
    for (const char* name : {"del", "show", "cp", "cl", "srch"})
        if (vm.count(name)) request.site = vm[name].as<std::string>();
    const bool selecting = request.command == Command::CopyLogin || request.command == Command::CopyPassword ||
        request.command == Command::Show || request.command == Command::Update || request.command == Command::Delete;
    if (vm.count("by-name") && !selecting) throw std::runtime_error("--by-name requires an entry command");
    request.by_number = selecting && !vm.count("by-name") && numeric_selector(request.site);
    request.table = !vm.count("plain") && (request.command == Command::List || request.command == Command::Search);
    request.scope = selection_scope();
    winsize size{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col)
        request.columns = std::max(20u, std::min(240u, static_cast<unsigned>(size.ws_col)));
    const bool picker = (request.command == Command::CopyLogin || request.command == Command::CopyPassword) && request.site.empty();
    if (picker && !isatty(STDIN_FILENO)) throw std::runtime_error("copy without a selector requires a terminal; pass a site or number");
    ensure_storage(); remove_legacy_key_cache();
    if (request.command == Command::Lock || request.command == Command::Status) {
        if (request.command == Command::Status && (vm.count("timeout") || vm.count("no-cache")))
            throw std::runtime_error("--status does not change session settings");
        auto response = session_request(request, false); check_response(response);
        std::cout << (response.message.empty() ? "Vault locked; idle timeout 75 seconds" : response.message) << std::endl;
        return finish_output();
    }
    const char* setting = std::getenv("LOGPAS_CACHE_SECONDS");
    request.inherit_timeout = !vm.count("no-cache") && !vm.count("timeout") && !setting;
    request.timeout = vm.count("no-cache") ? 0 : parse_timeout(vm.count("timeout") ? vm["timeout"].as<std::string>() : (setting ? setting : "75"));
    if (!request.inherit_timeout && !request.timeout) {
        Request forget; forget.command = Command::Forget;
        auto response = session_request(forget, false); check_response(response);
    }
    CliSession session(request);
    auto& input = session.input;
    auto& info = session.info;
    request.ticket = info.auth_epoch;
    if (request.command == Command::Init) {
        if (info.flags & 1) throw std::runtime_error("vault already exists");
        if (info.flags & 2) throw std::runtime_error("backup exists; use --recover");
        request.new_password = input.twice("New master password: ", "Repeat new master password: ");
    } else if (request.command == Command::ValidateBackup) {
        if (!(info.flags & 2)) throw std::runtime_error("backup not found");
        request.ticket = info.ticket ? info.ticket : info.auth_epoch;
        Response validation;
        for (unsigned attempt = 0; attempt < 3; ++attempt) {
            validation = session_request(request);
            if (validation.result != Result::NeedAuth) break;
            if (attempt == 2) break;
            session.refresh(); request.ticket = info.auth_epoch;
            request.password = input.read("Backup master password: "); request.authenticated = true;
        }
        check_response(validation);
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
        if (info.flags & 1) session.unlock_if_needed();
        if (request.command == Command::PurgeBackup) {
            if (!(info.flags & 2)) throw std::runtime_error("backup not found");
            request.entry_revision = info.entry_revision;
            if (input.confirmation("Type DELETE BACKUP to remove vault.enc.bak: ") != "DELETE BACKUP")
                throw std::runtime_error("backup removal cancelled");
        }
        if (picker) {
            const auto original = request.command;
            request.command = Command::List; request.table = true;
            auto list = session.perform(true);
            std::cout.write(list.payload.data(), static_cast<std::streamsize>(list.payload.size()));
            std::cout.flush();
            if (!std::cout) throw std::runtime_error("cannot write stdout");
            publish_list(request, list);
            request.command = original; request.table = false; request.selection = list.selection;
            if (!list.flags) throw std::runtime_error("vault is empty");
            for (;;) {
                const auto choice = input.confirmation("Record number (Enter cancels): ");
                if (choice.empty()) throw std::runtime_error("selection cancelled");
                unsigned long number = 0;
                if (numeric_selector(choice)) { try { number = std::stoul(choice); } catch (...) {} }
                if (number && number <= list.flags) { request.site = choice; request.by_number = true; break; }
                std::cout << "Choose a number from the displayed list.\n";
            }
        }
        Response description;
        if (request.command == Command::Delete || request.command == Command::Update) description = session.describe();
        if (request.command == Command::Delete) {
            std::cout.write(description.payload.data(), static_cast<std::streamsize>(description.payload.size()));
            const auto answer = input.confirmation("Delete this record? [y/N]: ");
            if (answer != "y" && answer != "Y" && answer != "yes") throw std::runtime_error("deletion cancelled");
        }
        if (edit_form) {
            std::cout.write(description.payload.data(), static_cast<std::streamsize>(description.payload.size()));
            const auto login = input.confirmation("New login (Enter keeps the current login): ");
            if (!login.empty()) { request.login = login; request.keep_login = false; }
            const auto answer = input.confirmation("Change entry password? [y/N]: ");
            if (answer == "y" || answer == "Y" || answer == "yes") request.keep_password = false;
            if (request.keep_login && request.keep_password) { std::cout << "No changes.\n"; return finish_output(); }
        }
        if (request.command == Command::Add || (request.command == Command::Update && !request.keep_password))
            request.entry_password = input.twice("Entry password: ", "Repeat entry password: ");
        if (request.command == Command::ChangePassword || request.command == Command::Import)
            request.new_password = input.twice("New master password: ", "Repeat new master password: ");
    }
    Response response = session.perform();
    if (request.command == Command::Export) {
        write_export(response.payload);
    } else if (!response.payload.empty()) {
        if ((request.command == Command::List || request.command == Command::Search) && !request.table && isatty(STDOUT_FILENO)) {
            // --plain retains verbatim machine output when redirected. An
            // interactive terminal still needs protection from format controls.
            for (size_t begin = 0; begin < response.payload.size();) {
                size_t end = begin;
                while (end < response.payload.size() && response.payload.data()[end] != '\n') ++end;
                SecretBytes line;
                append_terminal_line(line, SecretView(response.payload.data() + begin, end - begin));
                std::cout.write(line.data(), static_cast<std::streamsize>(line.size()));
                begin = end + 1;
            }
        } else std::cout.write(response.payload.data(), static_cast<std::streamsize>(response.payload.size()));
        std::cout.flush();
        if (!std::cout) throw std::runtime_error("cannot write stdout");
        if ((request.command == Command::List || request.command == Command::Search) && request.table)
            publish_list(request, response);
    }
    if (response.result == Result::DurabilityUncertain) {
        input.discard_pending();
        std::cerr << "warning: " << response.message << std::endl; return 3;
    }
    if (!response.message.empty()) std::cout << response.message << std::endl;
    return finish_output();
}
