#!/bin/bash
# mock-pairing-test.sh - offline acceptance test for bench-player's pairing handshake.
#
#   ./tools/bench/mock-pairing-test.sh
#
# Starts tools/bench/mock-sunshine.py (pairing HTTP :47989 + mTLS HTTPS :47984, getservercert
# held 3 s to mimic the human typing the PIN, Beast-style RST after the clientchallenge answer)
# and runs bench-player.exe 127.0.0.1 Steam --pair-only against it.
#
# PASS = the mock saw serverinfo -> getservercert -> clientchallenge -> serverchallengeresp ->
#        clientpairingsecret -> pairchallenge IN ORDER with all crypto checks holding,
#        AND the bench exited 0 with no abort. Only the mock we started is ever killed (by pid;
#        the run refuses to start if the ports are already held by someone else).
set -uo pipefail
cd "$(dirname "$0")/../.."

PY="${PYTHON:-python}"
PORTS="47989 47984"
PIN=123456

ports_free() {
    "$PY" - "$PORTS" <<'EOF'
import socket, sys
for p in sys.argv[1].split():
    s = socket.socket()
    r = s.connect_ex(("127.0.0.1", int(p)))
    s.close()
    if r == 0:
        sys.exit(1)
sys.exit(0)
EOF
}

wait_ports_up() {
    for _ in $(seq 1 60); do
        if "$PY" - "$PORTS" <<'EOF'
import socket, sys
for p in sys.argv[1].split():
    s = socket.socket()
    r = s.connect_ex(("127.0.0.1", int(p)))
    s.close()
    if r != 0:
        sys.exit(1)
sys.exit(0)
EOF
        then return 0; fi
        sleep 0.25
    done
    return 1
}

ports_free || { echo "FAIL: ports $PORTS are already in use by someone else - refusing to start/kill anything"; exit 1; }

MO_BENCH_PIN=$PIN "$PY" tools/bench/mock-sunshine.py --pin "$PIN" --delay 3 &
MOCK=$!
cleanup() {
    if kill -0 "$MOCK" 2>/dev/null; then          # only OUR python, by pid
        kill "$MOCK" 2>/dev/null
        echo "[test] stopped mock pid $MOCK"
    fi
}
trap cleanup EXIT INT TERM

wait_ports_up || { echo "FAIL: mock did not come up on $PORTS"; exit 1; }
echo "[test] mock up (pid $MOCK), running bench-player --pair-only..."
echo "--------------------------------------------------"

MO_BENCH_PIN=$PIN ./tools/bench/bench-player.exe 127.0.0.1 Steam --pair-only
BENCH_RC=$?
if [ "$BENCH_RC" != 0 ] && kill -0 "$MOCK" 2>/dev/null; then
    kill "$MOCK" 2>/dev/null              # the handshake died - no reason to wait for the watchdog
fi

wait "$MOCK"
MOCK_RC=$?
trap - EXIT INT TERM

echo "--------------------------------------------------"
echo "[test] bench rc=$BENCH_RC   mock rc=$MOCK_RC"
if [ "$BENCH_RC" = 0 ] && [ "$MOCK_RC" = 0 ]; then
    echo "MOCK PAIRING TEST: PASS - full sequence completed despite the 3 s getservercert hold; no abort fired"
    exit 0
else
    echo "MOCK PAIRING TEST: FAIL"
    exit 1
fi
