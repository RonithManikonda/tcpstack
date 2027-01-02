include(FetchContent)
FetchContent_Declare(googletest
  GIT_REPOSITORY https://github.com/google/googletest.git
  GIT_TAG v1.15.2)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

set(TCPSTACK_TESTS
  test_address
  test_arp
  test_bytes
  test_checksum
  test_clock
  test_ethernet
  test_hex
  test_icmp
  test_impairments
  test_ipv4
  test_link
  test_mutation
  test_pcap
  test_rate_limiter
  test_seq_num
  test_stack
  test_tcp
  test_tcp_header
  test_event_queue
  test_time
  test_udp
  test_world
)

foreach(test ${TCPSTACK_TESTS})
  add_executable(${test} ${test}.cpp)
  # tcpstack_sim brings in the core library too.
  target_link_libraries(${test} PRIVATE tcpstack_sim tcpstack_warnings GTest::gtest_main)
  # For fuzz/checks.hpp, which the mutation test shares with the fuzzers.
  target_include_directories(${test} PRIVATE ${PROJECT_SOURCE_DIR}/fuzz)
  add_test(NAME ${test} COMMAND ${test})
endforeach()
