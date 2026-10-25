#include "cli.hpp"
#include "session.hpp"
#include "secure_input.hpp"
#include <sodium.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <cstdlib>
#include <exception>
#include <iostream>

int main(int argc, char** argv) {
    if (sodium_init() < 0) {
        std::cerr << "error: libsodium initialization failed\n";
        return EXIT_FAILURE;
    }
    try {
        struct rlimit limit{0, 0};
        if (setrlimit(RLIMIT_CORE, &limit) != 0) throw std::runtime_error("cannot disable core dumps");
        // RLIMIT_CORE alone does not prevent piped collectors such as Apport.
        if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0 ||
            prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) != 0)
            throw std::runtime_error("cannot disable process memory dumps");
        install_signal_handlers();
        if (argc == 3 && std::string(argv[1]) == "--internal-agent")
            return run_session_agent(std::stoi(argv[2]));
        return run_cli(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
    } catch (...) {
        std::cerr << "error: unknown error\n";
    }
    return interruption_signal() ? 128 + interruption_signal() : EXIT_FAILURE;
}
