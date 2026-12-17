# SP26Fall_QKD

Semester project (Masters, 1st semester, Fall 2026) on **quantum key distribution (QKD)**.

## What this project is about

QKD lets two parties grow a shared secret key whose security rests on physics rather than on
computational assumptions. It only works if the **classical channel** used for post-processing
(basis sifting, error correction, privacy amplification) is authenticated. The textbook solution is
pre-shared keys with Wegman–Carter authentication, which is information-theoretically secure but
needs n(n−1)/2 pairwise keys for n users and uses up key material on every message.

We test whether **Kerberos** can replace those pairwise pre-shared keys: n long-term keys held by one
Key Distribution Center instead of roughly n² pairwise keys. We then measure what this gains (speed,
storage, scaling) and analyse what it costs in security (a trusted KDC, and only computational security).

## Planned deliverables

1. A working prototype with swappable authentication of the classical channel:
   - **A)** pre-shared keys + Wegman–Carter
   - **B)** Kerberos-lite
2. Measurements comparing A and B, plus a scaling model for large numbers of nodes.
3. A structured threat analysis (STRIDE + attack trees).
4. A report and a presentation.

Stretch goals: **C)** post-quantum signature authentication, real MIT Kerberos, and a formal protocol
model in Tamarin/ProVerif.

## Architecture

```
Benchmark harness: scenarios, metrics, plots                 (built)
Auth layer (swappable): none | PSK-HMAC | MIT Kerberos       (built; Wegman–Carter, PQC open)
Classical channel: TCP, metered                              (built; simulated latency open)
KMS: ETSI GS QKD 014-style key store and API                 (open)
Quantum layer: BB84 model -> fibre (noise, loss, Eve) -> sifting -> QBER estimate
               -> error correction (Cascade) -> privacy amplification (Toeplitz)   (built)
```

The quantum layer is a model of BB84, not a physical simulation. One QKD session works like this:

1. Alice sends random bits in random bases over a modelled fibre. The fibre can lose pulses
   (`--loss`) and flip bits (`--error-rate`). Eve can sit on it as well (`--eve`).
2. Bob reports which pulses he detected and his bases. Alice tells him where the bases matched
   (sifting).
3. They sacrifice a sample of the key to estimate the error rate (QBER). Above 11% they abort.
4. **Error correction (Cascade):** Bob fixes his errors by asking Alice for the parities of blocks
   of her key, many request/reply rounds. A 64-bit hash then confirms that the keys agree.
5. **Privacy amplification (Toeplitz hashing):** both sides shrink the key by everything Eve may
   know: her share from the error rate, plus every parity bit error correction revealed.

Every classical message in steps 2–5 goes through the selected authentication mode. A session has
about 60–100 messages, most of them from Cascade. That number is what makes the per-message cost of
each mode matter.

## Requirements

- **Docker** with the compose plugin, for anything that runs in containers (`run.sh`, `bench.sh`,
  `bench.cmd`)
- **Python 3.12+** on the host. The Docker scripts need no packages. The commands under
  [Without Docker](#without-docker) need the packages below.

One-time setup for running without Docker, tests and plots:

```bash
python3 -m venv .venv
```

```bash
. .venv/bin/activate
```

```bash
pip install -e '.[dev,bench]'
```

The first Docker command builds two images (`qkdsim-party`, `qkdsim-kdc`). That takes about a
minute. Later commands reuse them and pick up code changes automatically.

## Which command do I need?

| I want to… | Use |
| --- | --- |
| See one QKD session work, each party in its own container | [`./run.sh`](#demo-one-pair-in-docker-runsh) |
| Show that an eavesdropper is detected | [`./run.sh --eve`](#demo-one-pair-in-docker-runsh) |
| Show Kerberos authenticating a session against a real KDC | [`./run.sh --auth kerberos`](#demo-one-pair-in-docker-runsh) |
| Get numbers for the report: time, CPU, memory, storage, bytes, KDC load | [`./bench.sh sweep`](#benchmarks-benchsh) |
| Show how stored keys grow with the number of participants, PSK against Kerberos | [`./bench.sh scaling`](#benchmarks-benchsh) |
| Re-run one configuration that looks odd | [`./bench.sh run`](#benchmarks-benchsh) |
| Turn results into figures | [`./bench.sh plot`](#benchmarks-benchsh) |
| Quickly check a code change, step through it, or show the protocol on a laptop without Docker | [`python -m qkdsim`](#without-docker) |
| Run the parties as separate processes without Docker (e.g. three terminals in a lecture) | [`python -m qkdsim.node`](#without-docker) |
| Check nothing is broken | [`pytest`](#tests-and-linting) |

Rules of thumb:

- **Measurements always come from `bench.sh`.** It gives every party its own container, starts all
  pairs at the same moment and records everything. `run.sh` is for watching one session;
  `python -m qkdsim` runs both parties as threads of one process, so its timings mean nothing.
- **Kerberos needs Docker**, because it needs a KDC. Without Docker you get `none` and `psk`.
- **Leave the QKD options at their defaults unless you are testing them.** The defaults are a 2%
  error rate (a typical fibre link), no loss, Cascade and Toeplitz. If you change one for a
  benchmark, keep it the same across every mode you compare.

## Demo: one pair in Docker (`run.sh`)

Runs one Alice, one Bob (and a KDC or Eve when needed), each in its own container. Prints what the
parties say, including both key fingerprints, which must match. Results go to `results/demo/`.

No authentication. The baseline: shows the protocol and nothing else.

```bash
./run.sh
```

Pre-shared key: HMAC-SHA256 on every classical message, with a 32-byte key per pair.

```bash
./run.sh --auth psk
```

MIT Kerberos: starts a KDC; Alice gets a ticket (AS + TGS), authenticates to Bob (AP), and every
message carries a GSSAPI MIC (integrity tag). This is the mode to compare with PSK.

```bash
./run.sh --auth kerberos
```

Kerberos with every message also encrypted (GSSAPI wrap). Use it to show what encryption adds;
QKD itself only needs authentication.

```bash
./run.sh --auth kerberos-wrap
```

Eve intercepts the quantum link. The QBER jumps to about 25%, both sides abort and no key is made.
Neither Alice nor Bob is told Eve is there; they find out from the error rate.

```bash
./run.sh --eve
```

Two sessions in a row. The second reuses the Kerberos tickets (no AS, no TGS), which shows the
per-session cost once a node has logged in.

```bash
./run.sh --auth kerberos --rounds 2
```

A noisier fibre (5% errors instead of 2%): Cascade has more to fix, more bits leak, and the final
key gets shorter. Above about 8% so much leaks that often nothing is left, and the session aborts
with "nothing left after privacy amplification".

```bash
./run.sh --error-rate 0.05
```

A lossy fibre: 90% of the pulses never reach Bob (about 50 km of fibre at 0.2 dB/km). Bob only
reports the ones he detected, so the key is about 10× shorter. Loss costs key rate, not security.

```bash
./run.sh --loss 0.9
```

Sifting only, as before error correction and privacy amplification existed: 4 classical messages
per session. Set the error rate to 0, or the two keys will differ without anyone noticing.

```bash
./run.sh --ec none --pa none --error-rate 0
```

More pulses per session (default 10000). Longer keys, and the fixed 66-bit privacy-amplification
margin matters less.

```bash
./run.sh -n 50000
```

Every option, also usable together (e.g. `--auth psk --eve --loss 0.5`):

| Option | Default | Meaning |
| --- | --- | --- |
| `--auth` | `none` | `none`, `psk`, `kerberos` (= `kerberos-mic`) or `kerberos-wrap` |
| `--eve` | off | Intercept-resend eavesdropper on the quantum link |
| `-n`, `--pulses` | `10000` | Qubits Alice sends per session |
| `--rounds` | `1` | Sessions one after another |
| `--error-rate` | `0.02` | Fibre: chance a pulse's bit is flipped (the QBER you will see) |
| `--loss` | `0` | Fibre: chance a pulse never reaches Bob's detector (0.9 = 90%) |
| `--ec` | `cascade` | Error correction: `cascade` or `none` |
| `--pa` | `toeplitz` | Privacy amplification: `toeplitz` or `none` |
| `--timeout` | `300` | Seconds before the run counts as failed |

## Benchmarks (`bench.sh`)

Runs **N Alice–Bob pairs at the same moment**, one container per party and one KDC for all of them
in Kerberos mode, and measures connection time, CPU, memory, stored key material, bytes, messages
and KDC load. All details, the output columns and how to read them are in
[docs/BENCHMARK.md](docs/BENCHMARK.md).

Every mode × every number of pairs, repeated. This is the main command for results:

```bash
./bench.sh sweep --modes none,psk,kerberos,kerberos-wrap --pairs 1,2,4,8,16 --repeats 5
```

How stored key material grows with the number of participants: creates the real key files of a full
mesh of up to 1000 nodes, for PSK and for a real KDC, and measures them. Needs about 4 GB of free
disk while it runs.

```bash
./bench.sh scaling --batch final-scaling
```

The final sweep for the report, with nothing else running. 32 pairs need about 3.5 GiB of RAM.
`--rounds 2` also measures a second session with cached Kerberos tickets.

```bash
./bench.sh sweep --modes none,psk,kerberos --pairs 1,2,4,8,16,32 --repeats 20 --rounds 2 --batch final-sweep
```

Kerberos against PSK: the ratio of every cost with its confidence interval, and which of them count
as close.

```bash
./bench.sh compare results/final-sweep
```

The four figures of the report, from both batches, into `docs/figures/`:

```bash
./bench.sh figures --scaling results/final-scaling --sweep results/final-sweep
```

One configuration only, e.g. to re-check a point that looks odd:

```bash
./bench.sh run --mode kerberos --pairs 8 --repeats 5
```

The same, keeping the containers afterwards so you can look inside (`docker ps`, `docker logs`):

```bash
./bench.sh run --mode kerberos --pairs 2 --repeats 1 --keep
```

How the QKD settings change the authentication cost: Cascade's message count grows with the error
rate. Use a separate batch name, and compare it with a run at the default 2%.

```bash
./bench.sh sweep --modes none,psk,kerberos --pairs 1,4,16 --repeats 5 --error-rate 0.05 --batch err5
```

What error correction and privacy amplification cost, as a whole: the same sweep with only the 4
sifting messages per session.

```bash
./bench.sh sweep --modes none,psk,kerberos --pairs 1,4,16 --repeats 5 --ec none --pa none --error-rate 0 --batch sift-only
```

Draw the figures of a batch (one line per mode, mean and 95% confidence interval). They go to
`results/<batch>/plots/round0/`. Replace `<batch>` with the folder name the sweep printed, e.g.
`final`.

```bash
./bench.sh plot results/<batch>
```

The figures for the second session of each pair (Kerberos tickets cached). Only for batches run
with `--rounds 2` or more.

```bash
./bench.sh plot results/<batch> --round 1
```

Rebuild `parties.csv` and `runs.csv` from the raw events, e.g. after deleting a broken run folder.
`sweep` and `run` already do this after every run.

```bash
./bench.sh summarize results/<batch>
```

Options of `sweep` and `run`:

| Option | Default | Meaning |
| --- | --- | --- |
| `--modes` (sweep) / `--mode` (run) | `none,psk,kerberos` / `psk` | Modes: `none`, `psk`, `kerberos`, `kerberos-wrap` |
| `--pairs` | `1,2,4,8,16` / `1` | Simultaneous Alice–Bob pairs |
| `--repeats` | `3` | Fresh containers and KDC per configuration. Use at least 5; 10 for the report. |
| `--rounds` | `1` | Sessions per pair within one run |
| `--pulses` | `10000` | Qubits per session |
| `--error-rate`, `--loss`, `--ec`, `--pa` | `0.02`, `0`, `cascade`, `toeplitz` | As for `run.sh` |
| `--seed` | `1` | The same QKD sessions in every mode of a repeat (`0`: new randomness for each) |
| `--batch` | date-time | Output folder under `results/` |
| `--timeout` | `900` | Seconds per run |
| `--keep` | off | Leave the containers running afterwards |

### On Windows (`bench.cmd`)

`bench.cmd` takes the same commands and options as `bench.sh`. Run it in a Command Prompt or
PowerShell from the repository folder. It needs Docker Desktop (running, with Linux containers) and
Python 3.12+ from [python.org](https://www.python.org/downloads/).

`--pairs` sets the scale. N pairs are 2N participants, each in its own container, plus one KDC in
Kerberos mode. One size:

```bat
.\bench.cmd run --mode kerberos --pairs 8 --repeats 5
```

Every mode at a growing number of participants (2, 4, 8, 16, 32):

```bat
.\bench.cmd sweep --modes none,psk,kerberos,kerberos-wrap --pairs 1,2,4,8,16 --repeats 5 --batch win
```

The figures of that sweep (the first command is needed once):

```bat
py -m pip install matplotlib
.\bench.cmd plot results\win
```

Docker Desktop runs the containers in a virtual machine, which by default gets only part of the
PC's memory. Check that it has enough for the largest N (about 80 MiB per pair; see
[Sizing](docs/BENCHMARK.md#the-measurement-campaign)). Do not mix Windows and Linux results in one
comparison: the virtual machine changes the timings.

## Without Docker

Both parties in one process (two threads), printing the whole session. Fast, so it is the quickest
way to check a change or try the QKD options. Use it for demonstrations and debugging, never for
timings.

```bash
python -m qkdsim
```

With the pre-shared-key mode (Kerberos needs a KDC, so it is not available here):

```bash
python -m qkdsim --auth psk
```

With Eve on the link:

```bash
python -m qkdsim --eve
```

Reproducible: the same seed gives the same keys and messages every time. `--transcript` lists
every classical message.

```bash
python -m qkdsim --seed 42 --transcript
```

Noisy and lossy fibre, together:

```bash
python -m qkdsim --error-rate 0.05 --loss 0.5
```

`python -m qkdsim` takes `-n`, `--auth none|psk`, `--eve`, `--error-rate`, `--loss`, `--ec`,
`--pa`, `--seed`, `--show` (key bits to print) and `--transcript`; see
`python -m qkdsim --help`.

### Separate processes by hand

Each party as its own process over TCP on localhost, exactly as in a container. Useful to show the
three roles side by side, or to debug one party. Start Bob first, then Alice, each in its own
terminal (with the virtual environment active).

Terminal 1, Bob:

```bash
python -m qkdsim.node bob --classical-port 5000 --quantum-port 5001
```

Terminal 2, Alice:

```bash
python -m qkdsim.node alice --bob 127.0.0.1:5000 --quantum 127.0.0.1:5001
```

With Eve, start her between Bob and Alice in a third terminal…

```bash
python -m qkdsim.node eve --listen-port 5002 --forward 127.0.0.1:5001
```

…and point Alice's quantum link at her instead of Bob. Alice and Bob are not told:

```bash
python -m qkdsim.node alice --bob 127.0.0.1:5000 --quantum 127.0.0.1:5002
```

For PSK mode, create a shared key once…

```bash
head -c 32 /dev/urandom > /tmp/qkd-psk.key
```

…then add `--mode psk --psk-file /tmp/qkd-psk.key` to both Bob's and Alice's command, e.g.:

```bash
python -m qkdsim.node bob --classical-port 5000 --quantum-port 5001 --mode psk --psk-file /tmp/qkd-psk.key
```

```bash
python -m qkdsim.node alice --bob 127.0.0.1:5000 --quantum 127.0.0.1:5001 --mode psk --psk-file /tmp/qkd-psk.key
```

The fibre options `--error-rate` and `--loss` go to **Bob** (the fibre model is applied where the
fibre ends). `--ec` and `--pa` go to **both**, with the same value. All options of each party:

```bash
python -m qkdsim.node alice --help
```

```bash
python -m qkdsim.node bob --help
```

## Tests and linting

All unit and process tests (about 3 seconds; the Kerberos ones are skipped):

```bash
pytest
```

Also the Kerberos tests against a real KDC in Docker (about 15 seconds). Run these after touching
`kerberos.py`, the channel or the bench harness:

```bash
QKDSIM_DOCKER_TESTS=1 pytest
```

Only error correction, privacy amplification and the fibre model:

```bash
pytest tests/test_postprocessing.py
```

Style and common mistakes; must pass before a commit:

```bash
ruff check src tests
```

## Code map

| Module | Contents |
| --- | --- |
| `interfaces.py` | The contracts between components (see [docs/INTERFACES.md](docs/INTERFACES.md)) |
| `alice.py`, `bob.py` | Each side of BB84 (`QKDSender` / `QKDReceiver`), and each party as a process |
| `bb84.py` | The message flow, and the post-processing both sides share |
| `cascade.py` | Error correction: Cascade (batched), and the no-op `NoCorrection` |
| `privacy.py` | Privacy amplification: Toeplitz hashing and the secret-key-length formula |
| `quantum.py` | Pulses, the fibre model (`NoisyChannel`: noise, loss), Eve, and the pulse links |
| `sifting.py`, `codec.py` | Basis sifting; how messages and bit arrays become bytes |
| `party.py` | Options, choice of authenticator, coordinated start, measurements |
| `channel.py` | In-memory and TCP channels; `MeteredChannel`, `AuthenticatedChannel` |
| `noauth.py`, `psk.py`, `kerberos.py` | The three authentication modes |
| `metrics.py` | Event sinks, timers, memory and network readings |
| `bench/` | The benchmark harness that runs on the host |

What the simulation leaves out, and why, is listed in
[docs/SIMPLIFICATIONS.md](docs/SIMPLIFICATIONS.md).

## Team

Group of 6 students; deadline 2026-12-18.
