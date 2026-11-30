#!/usr/bin/env bash
# One QKD session between one Alice-Bob pair, each party in its own Docker container.
#
#   ./run.sh                          no authentication
#   ./run.sh --auth psk               pre-shared key, HMAC-SHA256 on every message
#   ./run.sh --auth kerberos          MIT Kerberos, MIC on every message (starts a KDC too)
#   ./run.sh --auth kerberos-wrap     MIT Kerberos, every message encrypted as well
#   ./run.sh --eve -n 5000            Eve intercepts the quantum link; 5000 pulses
#   ./run.sh --rounds 2               two sessions in a row (the second reuses Kerberos tickets)
#   ./run.sh --error-rate 0.05        noisier fibre (default 0.02); Cascade has more to correct
#   ./run.sh --loss 0.9               90% of the pulses never reach Bob's detector
#   ./run.sh --ec none --pa none      skip error correction / privacy amplification (baseline)
#
# Needs Docker with the compose plugin and Python 3.12+ on the host (no packages).
# Many pairs at once, with measurements: ./bench.sh (see docs/BENCHMARK.md).
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-}" in -h|--help) sed -n '2,15p' "$0"; exit 0 ;; esac
PYTHONPATH=src exec python3 -m qkdsim.bench demo "$@"
