# Benchmark: comparing the authentication modes

The benchmark answers two questions:

- **A. How does stored key material grow with the number of participants n?** The
  [storage scenario](#a-stored-key-material-scaling) creates the real key files of a full mesh of up
  to 1000 nodes, for PSK and Kerberos, and measures them. No QKD sessions run.
- **B. What does Kerberos cost compared with PSK in everything else?** The [sweep](#b-the-sweep)
  runs real QKD sessions in containers, and [`compare`](#kerberos-against-psk-compare) turns them
  into ratios with a fixed rule for what counts as "close".

The results are in [RESULTS.md](RESULTS.md).

## A. Stored key material (`scaling`)

```bash
./bench.sh scaling --batch final-scaling       # n = 2 to 1000, 3 repeats, a few minutes
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--nodes` | `2,5,10,20,30,35,40,50,100,200,500,1000` | Numbers of participants. Leave a gap of at least 2, because one node joins after each size. |
| `--repeats` | `3` | Each with new keys and a fresh KDC. File sizes hardly vary, so a few are enough. |
| `--batch` | date-time | Name of the output folder under `results/` |

Everyone may talk to everyone (full mesh):

| | PSK | Kerberos |
| --- | --- | --- |
| A node stores | one 32-byte file per peer, n − 1 files | one keytab, with one AES-256 and one AES-128 key |
| Elsewhere | nothing | the KDC's database (a copy of every node's keys) and its master key file |
| Temporary | nothing | ticket cache: the login ticket (TGT) and one service ticket per peer contacted |

One mesh per repeat grows through the sizes. At each size the files are measured, then one more node
really joins and the files are compared before and after. An old node, with its keytab unchanged, then
has to get a ticket for the new one; otherwise the run fails. At the end one node fetches tickets for
up to n − 1 peers with the same code a QKD session uses, and its cache file is measured. All keys
are deleted afterwards. With 1000 nodes the PSK files need about 4 GB of disk for a while, because
each 32-byte file occupies a whole disk block.

**What the numbers mean**

- "Bytes" are file contents, not disk blocks and not RAM. Storage and process memory are different
  results; always say which one you mean.
- The comparison leans towards PSK: its files hold the bare key, while a keytab also holds names,
  timestamps and versions (154 bytes for 48 bytes of keys). The peer's name in the PSK file name is
  not counted.
- The database grows in pages, so the network total of Kerberos grows in small steps. It includes
  MIT's built-in principals.
- Node names have a fixed length (`qkd/node0001`). Longer names make keytabs and tickets longer.
- A ticket fetched in the same second as the login is 19 bytes smaller, because it leaves out its
  start time. The probe waits for that second to pass. The sweep's `storage_bytes` contains the
  smaller ticket.

`scaling.csv` has one row per repeat and n, `tickets.csv` one per repeat and number of peers:

| Column | Meaning |
| --- | --- |
| `psk_node_keys`, `psk_node_bytes` | Keys and bytes one node stores |
| `psk_network_keys`, `psk_network_bytes` | Different keys in the network, and the bytes of all copies (each key is stored twice) |
| `krb_node_keys`, `krb_node_key_bytes`, `krb_node_bytes` | Keys in one keytab, their bare length, and the file size |
| `krb_network_keys` | Different node keys; the KDC holds a copy of all of them |
| `krb_keytabs_bytes`, `krb_kdc_db_bytes`, `krb_kdc_stash_bytes`, `krb_network_bytes` | All keytabs, the KDC's database and master key file, and their sum |
| `…_join_keys_created`, `…_join_files_delivered`, `…_join_bytes_delivered`, `…_join_existing_nodes_touched` | What one new node caused |
| `peers`, `cache_bytes` (`tickets.csv`) | Size of the ticket cache after contacting that many peers |

## B. The sweep

The sweep runs **N Alice–Bob pairs at the same moment**, every party in its own Docker container.
In Kerberos mode, one KDC serves all of them. Each run measures how long it takes until each pair is
authenticated and has a key, what that costs in CPU, memory, stored key material and bytes on the
wire, and the load it puts on the KDC.

Modes (`--mode`, or a comma-separated list with `--modes`):

| Mode | Variant name | What protects each classical message |
| --- | --- | --- |
| `none` | `none` | Nothing. This is the baseline: every other mode's cost is its difference from this one. |
| `psk` | `psk-hmac` | HMAC-SHA256 with a 32-byte key pre-shared per pair, plus a counter and one nonce from each side per session |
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
./bench.sh compare results/<batch>            # Kerberos / PSK ratios and which are close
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
| `--seed` | `1` | The QKD sessions of a repeat are the same in every mode: same bits, same errors, same number of messages. Only for benchmarks, because the QKD keys become predictable. `0`: new randomness for every session. Authentication keys are always random. |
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
   removes everything, including the KDC database. The keys and the KDC's master password are
   deleted from the run folder, so results can be shared.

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
| `handshake_wall_ns`, `handshake_cpu_ns` | `Authenticator.establish`. No work for none. PSK: one nonce each way. Kerberos: TGS + AP (Alice), AP (Bob). |
| `tgs_wall_ns` | Alice, Kerberos: first GSSAPI step = TGS exchange with the KDC + building the AP-REQ. Tiny in later rounds (ticket cached). |
| `ready_ns` | **T0 → this pair is authenticated** (Alice: AS + connect + handshake, plus any queueing) |
| `session_ready_ns`, `session_end_ns` | **Time to authenticated** and **time to key** of this session. Round 0: from T0, including the Kerberos login. Later rounds: from the start of that session, while `ready_ns` and `end_ns` would include the rounds before it. |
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
| `kdc_…` | These cover the whole run, so they are the same in the rows of every round |
| `kdc_cpu_ns` | CPU time of the `krb5kdc` daemon from just before T0 until every party had finished (from `/proc/<pid>/schedstat`, ns resolution) |
| `kdc_as_req`, `kdc_tgs_req` | Requests the KDC logged during the run. Expect N each in round 0. |
| `kdc_peak_rss_bytes` | Peak resident memory of `krb5kdc` |
| `kdc_db_bytes`, `kdc_principals` | Size of the KDC database (it grows in 8 KiB pages) and its number of principals (2N + 5 built-in) |

### Plots

`./bench.sh plot results/<batch> [--round k]` draws every metric against N, one line per mode, as the
mean over repeats with a 95% confidence interval (Student t). Only runs where every key matched are
used. `overview.png` puts the six main ones together. With few repeats the intervals are wide
(t = 12.7 for 2 repeats, 2.26 for 10): use **at least 5 repeats**, 10 for the final campaign.

## Kerberos against PSK (`compare`)

`./bench.sh compare results/<batch>` writes `compare.csv` and `compare.md`: for every cost the ratio
Kerberos / PSK, with first contact (round 0) and cached tickets (round 1) kept apart.

| Metric | Definition |
| --- | --- |
| Time to authenticated | `session_ready_ns` of Alice, mean over the pairs |
| Time to key | `session_end_ns` of Alice, mean over the pairs |
| CPU per message | `auth_msg_cpu_ns` / `auth_msg_calls`, Alice and Bob together |
| Added bytes per message | `auth_overhead_bytes` / `auth_msg_calls` |
| Process RAM | `proc_peak_rss_bytes`, mean of Alice and Bob; one value per process, so no rounds |

The slowest pair's times and all classical bytes of a session are listed as well. The KDC's load has
no PSK counterpart. It is extra cost, so it is reported on its own without a ratio.

**When is Kerberos "close"?** The rule was fixed before the final sweep and is the same for every
metric. It looks at the 95% confidence interval of the ratio:

- **close**: the whole interval is at or below 1.25
- **worse**: the whole interval is above 1.25
- **inconclusive**: anything else

A metric is close overall only if it is close at every number of pairs, and worse overall if it is
worse at any. 1.25 is the limit commonly used in equivalence testing; it was not derived from what
QKD needs. So always give the absolute difference too.

The ratio is taken per repeat, where both modes carried the same sessions on the machine in about the
same state, and then averaged on a log scale (geometric mean, Student t).

## The measurement campaign

For the report:

```bash
./bench.sh scaling --batch final-scaling
./bench.sh sweep --modes none,psk,kerberos --pairs 1,2,4,8,16,32 \
                 --repeats 20 --rounds 2 --batch final-sweep   # default QKD settings: 2% errors
./bench.sh compare results/final-sweep
./bench.sh figures --scaling results/final-scaling --sweep results/final-sweep   # docs/figures/
```

- **Sizing.** Each party needs about 40 MiB of RAM, so N pairs need about 2N × 40 MiB, plus the
  KDC. N = 64 is about 5–6 GiB. On a VM with 7.7 GiB, N = 32 left 1.6 GiB free with an editor open.
  `run.json` records the free memory once all parties are up (`host_available_bytes`) and the pages
  swapped during the run (`host_swapped_pages`).
- **Run time.** On a 4-core VM, runs with N ≤ 8 took 4–8 s each, mostly container start-up. Larger
  N takes longer to start, but the measured window itself stays short.
- **Before trusting a sweep,** check that `sessions_ok == sessions` and `keys_match_all` is `True`
  in `runs.csv`. A failed run is reported at the end of the sweep and left out of the CSVs; its
  `run.json` holds the error and `logs.txt` the details.
- **Keep the machine otherwise idle.** Every container shares its CPUs, and that contention is part
  of what is measured.

## How to read the numbers

- **Messages per session vary.** Cascade needs a different number of round trips each session
  (it depends on where the errors fall). With `--seed` the number is the same in every mode of a
  repeat; without it, and in batches made before that option existed, it also differs between modes.
  Compare per-message costs (`cpu_per_message` plot) as well as per-session totals, and report the
  mean number of messages next to them.
- **Cost of a mode = its difference from `none`.** All modes pay the same Python start-up, process
  memory and QKD work. That difference is the authentication cost.
- **Round 0 vs later rounds.**
  - Round 0 is a cold first contact: AS + TGS + AP.
  - Later rounds show the per-session cost once tickets are cached: AP only, no KDC request.
  - PSK does the same in every round: Alice and Bob exchange one 16-byte nonce each, without any
    third party. Its main cost is the key that has to be distributed beforehand, which the storage
    scenario measures (question A), not these timings.
- **PSK batches from before the nonces are not comparable with later ones.** Until 2026-12-17 PSK
  had no handshake, and a recorded session could be replayed to Alice (`tests/test_psk_replay.py`).
  Its time to authenticated was therefore lower. Batches made before that keep their old numbers.
- **The KDC's listen queue is 128, not MIT's default of 5** (docs/SIMPLIFICATIONS.md #22). With 5,
  from about 16 simultaneous pairs on, some Alices wait ~1 s for their TGT (a dropped TCP connection,
  then libkrb5's 1 s fallback to UDP). To show that for the report, set `kdc_tcp_listen_backlog = 5`
  in `krb5/kdc/config/kdc.conf`, run a separate batch, and set it back. Batches made before this
  setting was added used 5.
- **The sweep says nothing about storage scaling,** because each node has exactly one peer here. Use
  the storage scenario for that. `storage_bytes` is only what this one-peer node holds.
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
