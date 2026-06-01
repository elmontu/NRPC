cmake_minimum_required(VERSION 3.16)
project(RobustNRPC CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Default to Release if the user didn't say.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# Allow opting out of -march=native for portable distribution.
option(ROBUSTNRPC_NATIVE_ARCH
       "Compile with -march=native (binary will not be portable)" ON)

# -------------------------------------------------------------------------
# Required external dependencies
# -------------------------------------------------------------------------

# AFF3CT (https://aff3ct.github.io). Point AFF3CT_ROOT at the source tree
# whose build/lib/ contains the static libraries.
if(NOT DEFINED AFF3CT_ROOT)
    if(DEFINED ENV{AFF3CT_ROOT})
        set(AFF3CT_ROOT "$ENV{AFF3CT_ROOT}")
    endif()
endif()
if(NOT AFF3CT_ROOT)
    message(FATAL_ERROR
        "AFF3CT_ROOT is not set. Pass via `-DAFF3CT_ROOT=/path/to/aff3ct` "
        "or `export AFF3CT_ROOT=/path/to/aff3ct` before running cmake.")
endif()

set(AFF3CT_LIB "${AFF3CT_ROOT}/build/lib"
    CACHE PATH "Directory containing libaff3ct*.a / libcpptrace.a")

# AFF3CT static library name pattern (defaults to whatever is checked out,
# can override with -DAFF3CT_LIB_NAME=aff3ct-4.2.0).
set(AFF3CT_LIB_NAME "aff3ct-4.1.0"
    CACHE STRING "AFF3CT static-library base name (e.g. aff3ct-4.1.0)")

find_library(LIB_AFF3CT
             NAMES ${AFF3CT_LIB_NAME}
             PATHS ${AFF3CT_LIB} NO_DEFAULT_PATH)
find_library(LIB_CPPTRACE
             NAMES cpptrace
             PATHS ${AFF3CT_LIB}/streampu/lib/cpptrace/lib NO_DEFAULT_PATH)
if(NOT LIB_AFF3CT)
    file(GLOB LIB_AFF3CT "${AFF3CT_LIB}/libaff3ct*.a")
endif()
if(NOT LIB_CPPTRACE)
    file(GLOB LIB_CPPTRACE "${AFF3CT_LIB}/streampu/lib/cpptrace/lib/libcpptrace*.a")
endif()
if(NOT LIB_AFF3CT)
    message(FATAL_ERROR "Could not locate libaff3ct under ${AFF3CT_LIB}")
endif()

# libsodium (BLAKE2b session-key derivation + ChaCha20 PRG).
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)

# Threads — portable replacement for raw `pthread` link flag.
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

# -------------------------------------------------------------------------
# Library
# -------------------------------------------------------------------------
add_library(nrpc_lib STATIC
    src/RobustNRPC.cpp
    src/internal/gf256.cpp
    src/internal/keyed_concealer.cpp
    src/internal/polar_worker.cpp
    src/internal/thread_pool.cpp)

# Public header lives at the repo root (consumers `#include "RobustNRPC.hpp"`).
target_include_directories(nrpc_lib
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR})

# Internal headers (src/internal/*.hpp) and AFF3CT headers leak into
# nrpc_lib's compilation only; consumers don't need them.
target_include_directories(nrpc_lib
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${AFF3CT_ROOT}/include
        ${AFF3CT_ROOT}/src
        ${AFF3CT_ROOT}/lib/streampu/include
        ${AFF3CT_ROOT}/lib/MIPP/src
        ${AFF3CT_ROOT}/lib/streampu/lib/json/include
        ${AFF3CT_ROOT}/lib/rang/include
        ${AFF3CT_ROOT}/lib/streampu/lib/rang/include
        ${AFF3CT_ROOT}/lib/cli/include
        ${AFF3CT_ROOT}/lib/cli/src)
target_link_libraries(nrpc_lib PUBLIC PkgConfig::SODIUM)

# Optimisation flags only on Release configs. -march=native is opt-in.
target_compile_options(nrpc_lib PRIVATE
    $<$<CONFIG:Release>:-O3>
    $<$<CONFIG:RelWithDebInfo>:-O2>
    $<$<BOOL:${ROBUSTNRPC_NATIVE_ARCH}>:-march=native>)
target_compile_definitions(nrpc_lib PRIVATE
    $<$<CONFIG:Release>:NDEBUG>
    $<$<CONFIG:MinSizeRel>:NDEBUG>)

# -------------------------------------------------------------------------
# Executables
# -------------------------------------------------------------------------
set(NRPC_LINK_LIBS
    nrpc_lib
    ${LIB_AFF3CT}
    ${LIB_CPPTRACE}
    Threads::Threads
    m
    ${CMAKE_DL_LIBS})

# Basic demo — single roundtrip on a 1 MB payload.
add_executable(demo main.cpp)
target_link_libraries(demo PRIVATE ${NRPC_LINK_LIBS})
target_compile_options(demo PRIVATE
    $<$<CONFIG:Release>:-O3>
    $<$<BOOL:${ROBUSTNRPC_NATIVE_ARCH}>:-march=native>)

# Full evaluation suite — reliability, throughput, latency, ramp sweeps.
add_executable(full_suite full_suite.cpp)
target_link_libraries(full_suite PRIVATE ${NRPC_LINK_LIBS})
target_compile_options(full_suite PRIVATE
    $<$<CONFIG:Release>:-O3>
    $<$<BOOL:${ROBUSTNRPC_NATIVE_ARCH}>:-march=native>)

# -------------------------------------------------------------------------
# Tests (CTest)
# -------------------------------------------------------------------------
enable_testing()

add_executable(test_robustnrpc tests/test_robustnrpc.cpp)
target_link_libraries(test_robustnrpc PRIVATE ${NRPC_LINK_LIBS})
# Tests use C++17 structured bindings for readability; library remains C++14.
set_target_properties(test_robustnrpc PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF)
target_include_directories(test_robustnrpc PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_test(NAME robustnrpc_unit COMMAND test_robustnrpc)
set_tests_properties(robustnrpc_unit PROPERTIES TIMEOUT 120)

# Focused unit tests for the KeyedConcealer module (the cryptographic
# bridge between any linear code and the network share). This test target
# pokes into src/internal/, so it needs the internal include path.
add_executable(test_keyed_concealer tests/test_keyed_concealer.cpp)
target_link_libraries(test_keyed_concealer PRIVATE ${NRPC_LINK_LIBS})
set_target_properties(test_keyed_concealer PROPERTIES
    CXX_STANDARD 14
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF)
target_include_directories(test_keyed_concealer PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/src)

add_test(NAME keyed_concealer_unit COMMAND test_keyed_concealer)
set_tests_properties(keyed_concealer_unit PROPERTIES TIMEOUT 60)
