"""Benchmark harness (runs on the host): N Alice-Bob pairs at once, one container per party.

    python -m qkdsim.bench run   --mode kerberos --pairs 8 --repeats 3
    python -m qkdsim.bench sweep --modes none,psk,kerberos --pairs 1,2,4,8,16 --repeats 5
    python -m qkdsim.bench plot  results/<batch>

Only the standard library is needed (plus matplotlib for `plot`); numpy is not, so the host can
run it with a plain Python 3.12+. See docs/BENCHMARK.md.
"""
