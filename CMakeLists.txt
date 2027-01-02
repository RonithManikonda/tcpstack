cmake_minimum_required(VERSION 3.20)
project(tcpstack LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

option(TCPSTACK_BUILD_TESTS "Build the test suite" ON)
option(TCPSTACK_FUZZ "Build the libFuzzer targets in fuzz/ (Linux clang only)" OFF)
set(TCPSTACK_SANITIZER "none" CACHE STRING
  "Sanitizer: none|address|undefined|thread|address,undefined")
set_property(CACHE TCPSTACK_SANITIZER PROPERTY STRINGS
  none address undefined thread "address,undefined")

# ---- Sanitizers --------------------------------------------------------------
# Set for the whole tree before any target exists, so GoogleTest is instrumented
# too. Mixing instrumented and plain code gives false container-overflow reports.
if(NOT TCPSTACK_SANITIZER STREQUAL "none")
  add_compile_options(-fsanitize=${TCPSTACK_SANITIZER} -g -O1 -fno-omit-frame-pointer)
  add_link_options(-fsanitize=${TCPSTACK_SANITIZER})
  # UBSan's default is to print and keep going, so a test with UB still passes.
  if(TCPSTACK_SANITIZER MATCHES "undefined")
    add_compile_options(-fno-sanitize-recover=undefined)
  endif()
endif()

# ---- Fuzzing -----------------------------------------------------------------
# Coverage instrumentation everywhere, so the fuzzer can see inside the library.
# Only the targets in fuzz/ link the fuzzing engine. Apple clang reports itself
# as AppleClang and has no libFuzzer, so it is refused here.
if(TCPSTACK_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    message(FATAL_ERROR "TCPSTACK_FUZZ needs clang with libFuzzer, not ${CMAKE_CXX_COMPILER_ID}")
  endif()
  add_compile_options(-fsanitize=fuzzer-no-link)
endif()

# Warnings for our own targets only, not for fetched dependencies.
add_library(tcpstack_warnings INTERFACE)
target_compile_options(tcpstack_warnings INTERFACE -Wall -Wextra -Wpedantic)

# ---- Core library (no I/O, threads or clocks) --------------------------------
add_library(tcpstack STATIC
  src/address.cpp
  src/arp.cpp
  src/checksum.cpp
  src/ethernet.cpp
  src/hex.cpp
  src/icmp.cpp
  src/ipv4.cpp
  src/seq_num.cpp
  src/stack.cpp
  src/tcp.cpp
  src/tcp_header.cpp
  src/time.cpp
  src/udp.cpp
)
target_include_directories(tcpstack PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(tcpstack PUBLIC cxx_std_20)
target_link_libraries(tcpstack PRIVATE tcpstack_warnings)

# ---- Simulated network (tests and tools only) --------------------------------
# Kept out of the core library: the stack itself never sees a simulator type.
add_library(tcpstack_sim STATIC
  sim/src/event_queue.cpp
  sim/src/link.cpp
  sim/src/pcap.cpp
  sim/src/stack_host.cpp
  sim/src/world.cpp
)
target_include_directories(tcpstack_sim PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/sim/include)
target_link_libraries(tcpstack_sim PUBLIC tcpstack PRIVATE tcpstack_warnings)

if(TCPSTACK_BUILD_TESTS)
  enable_testing()
  add_subdirectory(test)
endif()

if(TCPSTACK_FUZZ)
  add_subdirectory(fuzz)
endif()
