#!/bin/sh
# Linux, a C++17 compiler, Python 3 and OpenSSL development headers suffice.
# Only the loopback broker is executed; plugin/tracing shims are empty stubs.
set -eu
cd "$(dirname "$0")/.."
build_dir=$(mktemp -d)
trap 'rm -f "$build_dir"/*; rmdir "$build_dir"' EXIT
for shim in connect_redirect watchdog_defeat_v2 allow_ptrace rdtsc_fake; do
    printf 'static unsigned char %s_embed_so[] = {0};\nstatic unsigned int %s_embed_so_len = 0;\n' "$shim" "$shim" > "$build_dir/${shim}_embed.h"
done
# Quote includes prefer the source directory; copy the two source files into
# the temporary directory so generated real shims can never be loaded here.
cp src/fake_broker.cpp "$build_dir/"
${CXX:-c++} -std=c++17 -O2 -pthread -Isrc -I"$build_dir" \
    tests/broker_driver.cpp "$build_dir/fake_broker.cpp" src/envelope.cpp \
    -lssl -lcrypto -o "$build_dir/broker-test"
python3 tests/test_fake_broker.py "$build_dir/broker-test"
${CXX:-c++} -std=c++17 -Isrc tests/test_soft_breakpoint.cpp -o "$build_dir/site-test"
"$build_dir/site-test"
