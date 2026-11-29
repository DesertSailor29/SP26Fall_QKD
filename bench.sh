#!/usr/bin/env bash
# Benchmark harness: N simultaneous Alice-Bob pairs, one container per party.
#
#   ./bench.sh run   --mode kerberos --pairs 8 --repeats 5
#   ./bench.sh sweep --modes none,psk,kerberos,kerberos-wrap --pairs 1,2,4,8,16 --repeats 5
#   ./bench.sh plot  results/<batch>          (needs matplotlib)
#
# See docs/BENCHMARK.md. Needs Docker with the compose plugin and Python 3.12+ on the host.
set -euo pipefail
cd "$(dirname "$0")"
PYTHONPATH=src exec python3 -m qkdsim.bench "$@"
