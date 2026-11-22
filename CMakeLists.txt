cmake_minimum_required(VERSION 3.7)

project(logpas VERSION 1.4.1)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE) # Если не указан тип сборки, собрать в режиме Release
  set(CMAKE_BUILD_TYPE Release)
endif()
message(STATUS "Build mode: ${CMAKE_BUILD_TYPE}")

if(NOT CMAKE_RUNTIME_OUTPUT_DIRECTORY)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_SOURCE_DIR}/bin/${CMAKE_BUILD_TYPE})
endif()

find_package(OpenSSL REQUIRED)
find_package(Boost REQUIRED COMPONENTS program_options)
find_package(Threads REQUIRED)

find_path(SODIUM_INCLUDE_DIR sodium.h)
find_library(SODIUM_LIB NAMES sodium)

if(NOT SODIUM_INCLUDE_DIR OR NOT SODIUM_LIB)
    message(FATAL_ERROR "libsodium development files were not found")
endif()

set(LOGPAS_SOURCES
    src/main.cpp
    src/cli.hpp
    src/cli.cpp
    src/clock.hpp
    src/display.hpp
    src/display.cpp
    src/text.hpp
    src/text.cpp
    src/clipboard.hpp
    src/clipboard.cpp
    src/wayland_clipboard.hpp
    src/wayland_clipboard.cpp
    src/crypto.hpp
    src/crypto.cpp
    src/entry.hpp
    src/fs.hpp
    src/fs.cpp
    src/generator.hpp
    src/generator.cpp
    src/secure_input.hpp
    src/secure_input.cpp
    src/secure_memory.hpp
    src/session.hpp
    src/session.cpp
    src/service.hpp
    src/service.cpp
    src/io.hpp
    src/vault.hpp
    src/vault.cpp
)

add_executable(logpas ${LOGPAS_SOURCES})

target_include_directories(logpas PRIVATE src)
target_include_directories(logpas PRIVATE ${SODIUM_INCLUDE_DIR})

target_compile_definitions(logpas PRIVATE
    BOOST_BIND_GLOBAL_PLACEHOLDERS
    LOGPAS_VERSION="${PROJECT_VERSION}"
)

if(TARGET OpenSSL::Crypto)
    set(LOGPAS_OPENSSL_CRYPTO OpenSSL::Crypto)
else()
    set(LOGPAS_OPENSSL_CRYPTO ${OPENSSL_CRYPTO_LIBRARY})
endif()

if(TARGET Boost::program_options)
    set(LOGPAS_BOOST_PROGRAM_OPTIONS Boost::program_options)
else()
    target_include_directories(logpas PRIVATE ${Boost_INCLUDE_DIRS})
    set(LOGPAS_BOOST_PROGRAM_OPTIONS ${Boost_PROGRAM_OPTIONS_LIBRARY})
endif()

target_link_libraries(logpas PRIVATE
    Threads::Threads
    ${LOGPAS_OPENSSL_CRYPTO}
    ${LOGPAS_BOOST_PROGRAM_OPTIONS}
    ${SODIUM_LIB}
    ${CMAKE_DL_LIBS}
)

install(TARGETS logpas DESTINATION ${CMAKE_INSTALL_BINDIR})

set(CPACK_GENERATOR "DEB")
set(CPACK_PACKAGE_NAME "logpas")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "alexandersobolev1990@gmail.com")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "xclip | xsel | libwayland-client0")
set(CPACK_STRIP_FILES ON)
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_FILE_NAME logpas_v${PROJECT_VERSION}.deb)
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
include(CPack)

include(CTest)
if(BUILD_TESTING)
    add_executable(logpas_core_tests tests/core.cpp src/vault.cpp src/crypto.cpp src/display.cpp src/text.cpp)
    target_include_directories(logpas_core_tests PRIVATE src ${SODIUM_INCLUDE_DIR} ${Boost_INCLUDE_DIRS})
    target_compile_definitions(logpas_core_tests PRIVATE BOOST_BIND_GLOBAL_PLACEHOLDERS)
    target_link_libraries(logpas_core_tests PRIVATE ${LOGPAS_OPENSSL_CRYPTO} ${SODIUM_LIB})
    add_test(NAME logpas_core COMMAND logpas_core_tests)
    add_executable(logpas_memory_tests tests/memory.cpp src/vault.cpp src/crypto.cpp src/text.cpp)
    target_include_directories(logpas_memory_tests PRIVATE src ${SODIUM_INCLUDE_DIR} ${Boost_INCLUDE_DIRS})
    target_compile_definitions(logpas_memory_tests PRIVATE BOOST_BIND_GLOBAL_PLACEHOLDERS)
    target_link_libraries(logpas_memory_tests PRIVATE ${LOGPAS_OPENSSL_CRYPTO} ${SODIUM_LIB})
    set_property(TARGET logpas_memory_tests APPEND_STRING PROPERTY LINK_FLAGS
        " -Wl,--wrap=sodium_malloc -Wl,--wrap=sodium_free")
    add_test(NAME logpas_memory COMMAND logpas_memory_tests)
    find_program(PYTHON_EXECUTABLE NAMES python3)
    if(PYTHON_EXECUTABLE)
        # The wrapper isolates HOME without changing the developer's HOME or
        # exposing the real vault. Fault injection is linked only into tests.
        add_executable(logpas_test ${LOGPAS_SOURCES} tests/environment.cpp)
        target_include_directories(logpas_test PRIVATE src ${SODIUM_INCLUDE_DIR} ${Boost_INCLUDE_DIRS})
        target_compile_definitions(logpas_test PRIVATE BOOST_BIND_GLOBAL_PLACEHOLDERS LOGPAS_VERSION="${PROJECT_VERSION}")
        target_link_libraries(logpas_test PRIVATE Threads::Threads ${LOGPAS_OPENSSL_CRYPTO}
            ${LOGPAS_BOOST_PROGRAM_OPTIONS} ${SODIUM_LIB} ${CMAKE_DL_LIBS})
        set_property(TARGET logpas_test APPEND_STRING PROPERTY LINK_FLAGS
            " -Wl,--wrap=getenv -Wl,--wrap=rename -Wl,--wrap=open -Wl,--wrap=openat -Wl,--wrap=renameat -Wl,--wrap=fsync -Wl,--wrap=write -Wl,--wrap=read -Wl,--wrap=__read_chk -Wl,--wrap=ppoll -Wl,--wrap=__ppoll_chk -Wl,--wrap=link -Wl,--wrap=close -Wl,--wrap=clock_gettime -Wl,--wrap=prctl -Wl,--wrap=sodium_mlock")
        add_test(NAME logpas_regressions
            COMMAND ${PYTHON_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/regressions.py $<TARGET_FILE:logpas_test> --quick)
        add_test(NAME logpas_clipboard_timer
            COMMAND ${PYTHON_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/regressions.py $<TARGET_FILE:logpas_test>
                Regressions.test_clipboard_deadline_survives_cli_and_preserves_other_selection)
        add_test(NAME logpas_user_scenarios
            COMMAND ${PYTHON_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/scenarios.py $<TARGET_FILE:logpas_test>)
        add_test(NAME logpas_usability
            COMMAND ${PYTHON_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/usability.py $<TARGET_FILE:logpas_test>)
        add_test(NAME logpas_security
            COMMAND ${PYTHON_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/security.py $<TARGET_FILE:logpas_test>)
        set_tests_properties(logpas_regressions PROPERTIES TIMEOUT 180)
        set_tests_properties(logpas_clipboard_timer PROPERTIES TIMEOUT 90)
        set_tests_properties(logpas_user_scenarios PROPERTIES TIMEOUT 600)
        set_tests_properties(logpas_usability PROPERTIES TIMEOUT 180)
        set_tests_properties(logpas_security PROPERTIES TIMEOUT 240)
    endif()
endif()

option(LOGPAS_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    include(CheckCXXSourceCompiles)
    set(LOGPAS_SAVED_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS}")
    set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3")
    check_cxx_source_compiles("#include <features.h>
        #if !defined(__USE_FORTIFY_LEVEL) || __USE_FORTIFY_LEVEL < 3
        #error FORTIFY level 3 unavailable
        #endif
        int main() { return 0; }" LOGPAS_HAS_FORTIFY_3)
    set(CMAKE_REQUIRED_FLAGS "${LOGPAS_SAVED_REQUIRED_FLAGS}")
    if(LOGPAS_HAS_FORTIFY_3)
        set(LOGPAS_FORTIFY_LEVEL 3)
    else()
        set(LOGPAS_FORTIFY_LEVEL 2)
    endif()
endif()
foreach(logpas_target logpas logpas_test logpas_core_tests)
    if(TARGET ${logpas_target} AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${logpas_target} PRIVATE -Wall -Wextra -Wpedantic)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            set_property(TARGET ${logpas_target} PROPERTY POSITION_INDEPENDENT_CODE TRUE)
            target_compile_options(${logpas_target} PRIVATE -fstack-protector-strong -Wformat -Werror=format-security)
            target_compile_definitions(${logpas_target} PRIVATE _GLIBCXX_ASSERTIONS)
            if(CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$" OR LOGPAS_SANITIZERS)
                target_compile_options(${logpas_target} PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=${LOGPAS_FORTIFY_LEVEL})
            endif()
            set_property(TARGET ${logpas_target} APPEND_STRING PROPERTY LINK_FLAGS " -pie -Wl,-z,relro,-z,now,-z,noexecstack")
        endif()
        if(LOGPAS_SANITIZERS)
            target_compile_options(${logpas_target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            # Boost's JSON parser becomes prohibitively slow with both -O0 and
            # instrumentation at the 32 MiB boundary. Keep debug symbols and
            # sanitizer checks while making the full input-limit test usable.
            if(CMAKE_BUILD_TYPE STREQUAL "Debug")
                target_compile_options(${logpas_target} PRIVATE -O2)
            endif()
            set_property(TARGET ${logpas_target} APPEND_STRING PROPERTY LINK_FLAGS " -fsanitize=address,undefined")
        endif()
    endif()
endforeach()
