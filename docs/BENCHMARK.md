# Benchmark: comparing the authentication modes

The benchmark runs **N Alice–Bob pairs at the same moment**, every party in its own Docker container.
In Kerberos mode, one KDC serves all of them. Each run measures how long it takes until each pair is
authenticated and has a key, what that costs in CPU, memory, stored key material and bytes on the
wire, and the load it puts on the KDC.

Modes (`--mode`, or a comma-separated list with `--modes`):

| Mode | Variant name | What protects each classical message |
| --- | --- | --- |
| `none` | `none` | Nothing. This is the baseline: every other mode's cost is its difference from this one. |
| `psk` | `psk-hmac` | HMAC-SHA256 with a 32-byte key pre-shared per pair, plus a counter |
| `kerberos` (= `kerberos-mic`) | `kerberos-mic` | MIT Kerberos through GSSAPI: a MIC (integrity tag), with GSSAPI sequence numbers |
| `kerberos-wrap` | `kerberos-wrap` | The same, but every message is also encrypted (GSSAPI wrap) |

QKD only needs the classical messages authenticated, not encrypted. So `kerberos-mic` is the fair
comparison with PSK, and `kerberos-wrap` shows what encryption would add on top.

## Running it

You need Docker with the compose plugin and Python 3.12+ on the host. The harness itself needs no
Python packages; `plot` needs matplotlib (`pip install matplotlib`, or `pip install -e '.[bench]'`).

```bash
./run.sh --auth kerberos                      # one pair, prints what the parties say (demo)
./bench.sh run   --mode psk --pairs 8 --repeats 5
./bench.sh sweep --modes none,psk,kerberos,kerberos-wrap --pairs 1,2,4,8,16 --repeats 5
./bench.sh plot  results/<batch>              # PNGs in results/<batch>/plots/round0/
./bench.sh summarize results/<batch>          # rebuild the CSVs (done after every run anyway)
```

On Windows use `bench.cmd` instead of `./bench.sh`, with the same options (see the
[README](../README.md#on-windows-benchcmd)).

The first call builds two images, `qkdsim-party` and `qkdsim-kdc`. That takes about a minute; later
calls reuse them.

| Option | Default | Meaning |
| --- | --- | --- |
| `--pairs` | `1` (run) / `1,2,4,8,16` (sweep) | Number of simultaneous Alice–Bob pairs. Runs 2N containers (+1 KDC). |
| `--pulses` | `10000` | Qubits per QKD session |
| `--repeats` | `3` | How many times each configuration runs, each time with fresh containers and a fresh KDC. The confidence intervals come from these. |
| `--rounds` | `1` | Sessions per pair, one after another, within one run. Round 0 is first contact. In later rounds Kerberos reuses the TGT and the service ticket (no AS, no TGS). |
| `--batch` | date-time | Name of the output folder under `results/` |
| `--timeout` | `900` | Seconds a run may take before it counts as failed |
| `--keep` | off | Leave the containers running after a run, for debugging |
| `--error-rate` | `0.02` | Fibre model: chance a pulse's bit is flipped, so roughly the QBER. Applied at Bob. |
| `--loss` | `0` | Fibre model: chance a pulse is lost before Bob's detector |
| `--ec` | `cascade` | Error correction: `cascade` or `none` |
| `--pa` | `toeplitz` | Privacy amplification: `toeplitz` or `none` |

The QKD settings are recorded in `batch.json`, `run.json` and as columns of both CSVs. Keep them
the same for every mode you compare: the number of messages per session, and so the
per-session authentication cost, grows with the error rate.

In a sweep the repeats are the outer loop. Each repeat goes through every configuration once, so
slow drift of the machine (thermal throttling, background jobs) spreads evenly over all of them.

## What happens in one run

1. The host writes a compose file and provisions the secrets. In `psk` mode that is one random key
   per pair. In `kerberos` mode the host starts a fresh KDC, creates the principals `alice<i>@PROJECT.TEST`
   and `qkd/bob<i>@PROJECT.TEST`, and exports one keytab per node. Each container sees only its own
   secrets.
2. All party containers start. Bobs listen; Alices load everything and wait.
3. When every party has reported ready, the host writes a start time **T0** (now + 1 s). Every Alice
   starts at T0. All containers share the host's clock, so times measured from T0 are comparable
   across parties. With Docker Desktop (Windows, macOS) the containers' clock is the one of its
   virtual machine, so the host first reads that clock and gives T0 in it (`clock_skew_ns` in
   `run.json`).
4. Each Alice:
   1. Kerberos only: AS exchange (TGT from her keytab).
   2. TCP connect to her Bob.
   3. Handshake (Kerberos: TGS with the KDC, then AP with Bob).
   4. Sends the pulses.
   5. Runs BB84 post-processing through the authenticated channel with Bob: sifting and the QBER
      estimate (4 messages), Cascade error correction (about 2 messages per round trip, 25–45
      round trips at 2% QBER), key confirmation and the privacy-amplification seed. That comes to
      about 60–100 messages per session.
5. The host waits until every container has exited, reads the KDC's counters, saves the logs, and
   removes everything, including the KDC database.

## Output

Each run writes `results/<batch>/<run_id>/`:

- `run.json`: the parameters, exit codes, timings of the run, and the KDC readings
- `results/<node>/events.jsonl`: everything that node measured, as `Event` records
- `logs.txt`: all container output
- `compose.yaml`: the exact setup used

Each batch also has:

- `batch.json`: parameters, plus the machine and the Docker version
- `parties.csv`: one row per party per session
- `runs.csv`: one row per run and round
- `plots/round<k>/`: the figures

**Always state the machine (from `batch.json`) next to any number you report.**

### `parties.csv` columns

Times are in ns, sizes in bytes. "Wall" is elapsed time; "CPU" is CPU time of that party's process,
which is single-threaded. Waiting for the peer or the KDC counts as wall time, not CPU time.

| Column | Meaning |
| --- | --- |
| `node`, `peer`, `role`, `round` | Who and which session; `ok` is false if the session failed |
| `keys_match` | This party's key fingerprint equals its peer's for the same round |
| `t_start_ns` | When this session started, relative to T0 |
| `as_wall_ns`, `as_cpu_ns` | Kerberos AS exchange: Alice gets her TGT (round 0 only) |
| `connect_wall_ns` | Alice's TCP connect to Bob |
| `handshake_wall_ns`, `handshake_cpu_ns` | `Authenticator.establish`. Zero work for none/PSK. Kerberos: TGS + AP (Alice), AP (Bob). |
| `tgs_wall_ns` | Alice, Kerberos: first GSSAPI step = TGS exchange with the KDC + building the AP-REQ. Tiny in later rounds (ticket cached). |
| `ready_ns` | **T0 → this pair is authenticated** (Alice: AS + connect + handshake, plus any queueing) |
| `qkd_wall_ns`, `qkd_cpu_ns` | The BB84 session: pulses, post-processing, and the per-message authentication |
| `end_ns` | **T0 → this party has its key** |
| `auth_msg_calls`, `auth_msg_cpu_ns`, `auth_msg_wall_ns` | protect/unprotect calls during QKD and their total cost |
| `auth_overhead_bytes` | Bytes the scheme added to the QKD messages (tags, counters, token headers) |
| `hs_*`, `qkd_*` | Classical channel, handshake phase and QKD phase: `messages_sent/recv`, `bytes_sent/recv`, `round_trips` |
| `quantum_bytes` | Size of the pulse frame on the (modelled) quantum link |
| `pulses`, `detected_bits`, `sifted_bits`, `sample_bits`, `key_bits`, `qber`, `aborted`, `abort_reason`, `fingerprint` | The QKD result. `detected_bits` < `pulses` with loss. `abort_reason`: `qber` (too many errors), `ec_failed` (keys still differ after Cascade), `key_too_short` (privacy amplification left nothing). |
| `ec_wall_ns`, `ec_cpu_ns` | Error correction, including the authentication of its messages |
| `ec_rounds` | Cascade's request/reply round trips |
| `ec_errors_corrected` | Bits Bob flipped (Bob only; 0 for Alice) |
| `leaked_bits` | Bits error correction disclosed: every parity Alice revealed plus the 64-bit confirmation hash |
| `corrected_bits`, `secret_bits` | Key length after error correction, and after privacy amplification (= `key_bits`) |
| `pa_wall_ns`, `pa_cpu_ns` | Privacy amplification (Toeplitz hash) |
| `storage_bytes` | Authentication material the node holds after the session. PSK: 32 bytes per peer. Kerberos: keytab, plus Alice's credential cache (TGT + service ticket). |
| `proc_peak_rss_bytes` | Peak resident memory of the party process. Includes ~33 MiB of Python + numpy, so compare against `none`. |
| `proc_process_cpu_ns` | Total CPU of the party process, start-up included |
| `proc_net_rx_bytes`, `proc_net_tx_bytes` | All traffic of the container, including the quantum link, TCP/IP headers and, for Alice in Kerberos mode, the KDC |
| `proc_cgroup_memory_peak_bytes` | Container memory peak as the kernel counts it. Shared page cache makes this unreliable between containers, so prefer `proc_peak_rss_bytes`. |

### `runs.csv` columns

These are per run and round. For each role (`alice_…`, `bob_…`) you get the **mean over the pairs**
of every numeric `parties.csv` column. The timing columns also get a `_p95` and a `_max` (the slowest
pair is what a user of N parallel links waits for). Also included: `sessions_ok` / `sessions`,
`keys_match_all`, `failed_parties`, `wall_s`, and in Kerberos mode the KDC readings:

| Column | Meaning |
| --- | --- |
| `kdc_cpu_ns` | CPU time of the `krb5kdc` daemon from just before T0 until every party had finished (from `/proc/<pid>/schedstat`, ns resolution) |
| `kdc_as_req`, `kdc_tgs_req` | Requests the KDC logged during the run. Expect N each in round 0. |
| `kdc_peak_rss_bytes` | Peak resident memory of `krb5kdc` |
| `kdc_db_bytes`, `kdc_principals` | Size of the KDC database (it grows in 8 KiB pages) and its number of principals (2N + 5 built-in) |

### Plots

`./bench.sh plot results/<batch> [--round k]` draws every metric against N, one line per mode, as the
mean over repeats with a 95% confidence interval (Student t). Only runs where every key matched are
used. `overview.png` puts the six main ones together. With few repeats the intervals are wide
(t = 12.7 for 2 repeats, 2.26 for 10): use **at least 5 repeats**, 10 for the final campaign.

## The measurement campaign

For the report, on the biggest machine available:

```bash
./bench.sh sweep --modes none,psk,kerberos,kerberos-wrap --pairs 1,2,4,8,16,32,64 \
                 --repeats 10 --rounds 2 --batch final      # default QKD settings: 2% errors
./bench.sh plot results/final              # round 0: first contact
./bench.sh plot results/final --round 1    # round 1: Kerberos tickets cached
```

- **Sizing.** Each party needs about 40 MiB of RAM, so N pairs need about 2N × 40 MiB, plus the
  KDC. N = 64 is about 5–6 GiB.
- **Run time.** On a 4-core VM, runs with N ≤ 8 took 4–8 s each, mostly container start-up. Larger
  N takes longer to start, but the measured window itself stays short.
- **Before trusting a sweep,** check that `sessions_ok == sessions` and `keys_match_all` is `True`
  in `runs.csv`. A failed run is reported at the end of the sweep and left out of the CSVs; its
  `run.json` holds the error and `logs.txt` the details.
- **Keep the machine otherwise idle.** Every container shares its CPUs, and that contention is part
  of what is measured.

## How to read the numbers

- **Messages per session vary.** Cascade needs a different number of round trips each session
  (it depends on where the errors fall), so `auth_msg_calls` varies between sessions and modes.
  Compare per-message costs (`cpu_per_message` plot) as well as per-session totals, and report the
  mean number of messages next to them.
- **Cost of a mode = its difference from `none`.** All modes pay the same Python start-up, process
  memory and QKD work. That difference is the authentication cost.
- **Round 0 vs later rounds.**
  - Round 0 is a cold first contact: AS + TGS + AP.
  - Later rounds show the per-session cost once tickets are cached: AP only, no KDC request.
  - PSK has no setup in either case. Its cost is the key that has to be distributed beforehand,
    which appears in `storage_bytes` and in the scaling model, not in these timings.
- **The KDC's listen queue is 128, not MIT's default of 5** (docs/SIMPLIFICATIONS.md #22). With 5,
  from about 16 simultaneous pairs on, some Alices wait ~1 s for their TGT (a dropped TCP connection,
  then libkrb5's 1 s fallback to UDP). To show that for the report, set `kdc_tcp_listen_backlog = 5`
  in `krb5/kdc/config/kdc.conf`, run a separate batch, and set it back. Batches made before this
  setting was added used 5.
- **Storage scaling** is the main argument for Kerberos, and the pairs topology does not show it,
  because each node has exactly one peer here. Every node stores one 32-byte key per peer under
  PSK, but one keytab under Kerberos however many peers it has. The analytic model (backlog M3)
  combines the measured per-node sizes with the peer count.
- **Network latency is not simulated** (docs/SIMPLIFICATIONS.md #15). To estimate a real network,
  add `round_trips × RTT` per phase; the round trips to the KDC are 1 for AS and 1 for TGS.
- **Small CPU numbers are mostly Python.** A few tens of µs per protected message is mostly
  interpreter overhead around the C code (OpenSSL HMAC, libkrb5). Compare the modes with each other,
  not with figures for C implementations.

## Adding a mode (e.g. Wegman–Carter)

1. Implement `Authenticator` and `Session` (see docs/INTERFACES.md). Then add the class to the
   contract tests in `tests/test_channel.py` and give it the attack tests.
2. Add the mode to `MODES` and `make_authenticator` / `variant_name` in `src/qkdsim/party.py`, and to
   `MODES` / `RunSpec.variant` in `src/qkdsim/bench/compose.py`. If it needs provisioning, add that to
   `bench/provision.py` and `bench/runner.py`.
3. Give it the next fixed colour slot in `STYLE` in `src/qkdsim/bench/plot.py` (slot 5: `#ee7fac`,
   marker `v`).
