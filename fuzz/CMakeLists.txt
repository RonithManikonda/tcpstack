# libFuzzer targets: one per parser, and one for the stack. Linux clang only: Apple clang ships no
# libFuzzer runtime. The root CMakeLists.txt already compiles everything with
# -fsanitize=fuzzer-no-link for coverage; linking -fsanitize=fuzzer adds the
# fuzzing engine and its main().
set(TCPSTACK_FUZZERS
  fuzz_arp
  fuzz_frame
  fuzz_icmp
  fuzz_ipv4
  fuzz_stack
  fuzz_tcp
  fuzz_udp
)

foreach(fuzzer ${TCPSTACK_FUZZERS})
  add_executable(${fuzzer} ${fuzzer}.cpp)
  target_link_libraries(${fuzzer} PRIVATE tcpstack tcpstack_warnings)
  target_link_options(${fuzzer} PRIVATE -fsanitize=fuzzer)
endforeach()
