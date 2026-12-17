#!/bin/bash
# Tests AUTH_REVOKE (drop all fingerprint authorizations), firmware 1.9.7+.
# macOS only. The device must be connected to this Mac.
#   ./run.sh           all tests (touch the sensor when prompted)
#   ./run.sh --auto    only the tests that need no touch
#   ./run.sh 5 6       only the given tests
#   ./run.sh --help    list of tests
# Exit code: 0 passed, 1 failed, 2 could not run, 3 some results invalid
set -e
cd "$(dirname "$0")"
bin=.build/auth-revoke-check
if [ ! -x "$bin" ] || [ main.swift -nt "$bin" ]; then
    mkdir -p .build
    swiftc -O -swift-version 5 main.swift -o "$bin"
fi
exec "$bin" "$@"
