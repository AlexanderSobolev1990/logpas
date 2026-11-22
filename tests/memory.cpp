// Inspect allocations before release, without reading freed memory. This target
// stays uninstrumented: ASan replaces mlock with a no-op, so real kernel locking
// and RLIMIT_MEMLOCK must be checked independently of sanitizer builds.
#include "vault.hpp"
#include "crypto.hpp"
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <new>
#include <cstdio>
#include <cstdint>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
union Header { std::max_align_t alignment; size_t size; };
struct Allocation { void* pointer; size_t size; };
Allocation locked[2048]{};
bool inspecting = false;
unsigned ordinary_leaks = 0, unwiped = 0, live = 0;
const char marker[] = "AUDIT_PASSWORD_MARKER_0123456789";
void release(void* pointer) noexcept {
    if (!pointer) return;
    auto* header = static_cast<Header*>(pointer) - 1;
    const auto* bytes = static_cast<const char*>(pointer);
    if (inspecting)
        for (size_t i = 0; i + sizeof(marker) - 1 <= header->size; ++i)
            if (std::memcmp(bytes + i, marker, sizeof(marker) - 1) == 0) { ++ordinary_leaks; break; }
    std::free(header);
}
void require(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
bool kernel_locked(const void* pointer) {
    FILE* maps = std::fopen("/proc/self/smaps", "r");
    if (!maps) return false;
    char line[1024];
    bool selected = false, result = false;
    while (std::fgets(line, sizeof(line), maps)) {
        unsigned long begin, end;
        if (std::sscanf(line, "%lx-%lx", &begin, &end) == 2)
            selected = reinterpret_cast<std::uintptr_t>(pointer) >= begin && reinterpret_cast<std::uintptr_t>(pointer) < end;
        if (selected && std::strncmp(line, "VmFlags:", 8) == 0) {
            result = std::strstr(line, " lo ") || std::strstr(line, " lo\n"); break;
        }
    }
    std::fclose(maps);
    return result;
}
}
void* operator new(size_t size) {
    if (size > static_cast<size_t>(-1) - sizeof(Header)) throw std::bad_alloc();
    auto* header = static_cast<Header*>(std::malloc(sizeof(Header) + size));
    if (!header) throw std::bad_alloc();
    header->size = size;
    return header + 1;
}
void* operator new[](size_t size) { return ::operator new(size); }
void operator delete(void* pointer) noexcept { release(pointer); }
void operator delete[](void* pointer) noexcept { release(pointer); }
void operator delete(void* pointer, size_t) noexcept { release(pointer); }
void operator delete[](void* pointer, size_t) noexcept { release(pointer); }
extern "C" void* __real_sodium_malloc(size_t);
extern "C" void __real_sodium_free(void*);
extern "C" void* __wrap_sodium_malloc(size_t size) {
    void* pointer = __real_sodium_malloc(size);
    if (pointer && inspecting) {
        bool saved = false;
        for (auto& item : locked) if (!item.pointer) {
            item = {pointer, size}; ++live; saved = true; break;
        }
        if (!saved) std::abort();
    }
    return pointer;
}
extern "C" void __wrap_sodium_free(void* pointer) {
    for (auto& item : locked) if (pointer && item.pointer == pointer) {
        const auto* bytes = static_cast<const unsigned char*>(pointer);
        for (size_t i = 0; i < item.size; ++i) if (bytes[i]) { ++unwiped; break; }
        item.pointer = nullptr; --live; break;
    }
    __real_sodium_free(pointer);
}
int main() {
    if (sodium_init() < 0) return 1;
    try {
        inspecting = true;
        auto* ordinary = new char[sizeof(marker)];
        std::memcpy(ordinary, marker, sizeof(marker));
        delete[] ordinary;
        void* protected_control = __wrap_sodium_malloc(sizeof(marker));
        std::memcpy(protected_control, marker, sizeof(marker));
        __wrap_sodium_free(protected_control);
        inspecting = false;
        require(ordinary_leaks == 1 && unwiped == 1 && !live, "allocation observers did not detect the controls");
        ordinary_leaks = unwiped = 0;
        SecureKey key; key.allocate();
        inspecting = true;
        for (bool malformed : {false, true}) {
            SecretBytes json;
            const char input[] = "{\"entries\":[{\"site\":\"site\",\"login\":\"user\",\"password\":\"AUDIT_PASSWORD_MARKER_0123456789\\nAUDIT_PASSWORD_MARKER_0123456789\\u0000\\u202e\\ud83d\\udd10";
            json.append(input, sizeof(input) - 1);
            if (!malformed) json.append("\"}]}");
            Vault vault;
            bool rejected = false;
            try { vault.parse_json(json); } catch (const std::exception&) { rejected = true; }
            require(rejected == malformed, "parser error-path mismatch");
            if (malformed) continue;
            require(kernel_locked(vault.records()[0].password.data()), "entry password is not kernel-locked");
            require(kernel_locked(json.data()), "JSON is not kernel-locked");
            auto plain = vault.dump_json();
            std::vector<unsigned char> nonce, tag;
            const auto cipher = encrypt_data(plain, key, nonce, tag);
            auto decoded = decrypt_data(cipher, key, nonce, tag);
            require(kernel_locked(decoded.data()), "decrypted data is not kernel-locked");
            Entry replacement("other", "user", vault.records()[0].password);
            vault.add(replacement);
            require(vault.remove("site"), "cannot remove memory-test entry");
            replacement.password.push_back('!');
            require(vault.update(replacement), "cannot update memory-test entry");
            SecretBytes growing;
            for (unsigned i = 0; i < 4096; ++i) growing.append(marker, sizeof(marker) - 1);
            auto copy = growing.clone();
            growing.resize(15); growing.clear();
        }
        inspecting = false;
        require(!ordinary_leaks && !unwiped && !live, "secret allocation was not wiped before release");
        const pid_t child = fork();
        require(child >= 0, "cannot fork memlock test");
        if (!child) {
            rlimit limit{0, 0};
            if (setrlimit(RLIMIT_MEMLOCK, &limit) != 0) _exit(2);
            try { SecretBytes bytes; bytes.resize(4096); }
            catch (const std::runtime_error& error) {
                _exit(std::strstr(error.what(), "memlock") ? 0 : 3);
            }
            _exit(4);
        }
        int status = 0;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "memlock failure silently accepted");
        std::puts("Parser success/errors, growth, decryption, pre-free wiping and kernel memory locking passed");
    } catch (const std::exception& error) { std::fprintf(stderr, "%s\n", error.what()); return 1; }
}
