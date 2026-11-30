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

## Architecture (planned)

```
Benchmark harness: scenarios, metrics, scaling model, plots
Auth layer (swappable): A) PSK+Wegman–Carter | B) Kerberos-lite | C) PQC
Classical channel: message transport + simulated latency
KMS: ETSI GS QKD 014-style key store and API
Quantum layer: BB84 model -> sifting -> error correction -> privacy amplification
```

Built so far: the BB84 model up to the QBER estimate (no error correction or privacy amplification
yet), the authentication layer with none / PSK-HMAC / real MIT Kerberos, the TCP channel, and the
benchmark harness. The KMS, Wegman–Carter, simulated latency and PQC are still open.

The quantum layer is a model of BB84 (configurable error rate, loss and an optional eavesdropper),
not a physical simulation.

## Running it

Every party runs in its own Docker container. You need Docker with the compose plugin and
Python 3.12+ on the host.

```bash
./run.sh                         # one Alice-Bob pair, no authentication
./run.sh --auth psk              # pre-shared key (HMAC-SHA256 on every message)
./run.sh --auth kerberos         # MIT Kerberos: a KDC container, AS + TGS + AP, a MIC per message
./run.sh --auth kerberos-wrap    # Kerberos, every message encrypted as well
./run.sh --eve -n 5000           # Eve intercepts the quantum link: the QBER goes to ~25%, both abort
```

Alice and Bob talk over a classical TCP link, authenticated according to the mode. The quantum link
is a separate connection, either from Alice to Bob or from Alice to Eve to Bob. Neither Alice nor Bob
is told whether Eve is there; they find out from the error rate. Each side prints a SHA-256
fingerprint of its final key, so you can check that they match.

### Benchmarks

`./bench.sh` runs N pairs at the same moment, all of them sharing one KDC in Kerberos mode. It
measures:

- connection and handshake time (AS, TGS + AP)
- CPU per phase and per message
- peak memory
- stored authentication material
- bytes and round trips
- the KDC's load

```bash
./bench.sh sweep --modes none,psk,kerberos,kerberos-wrap --pairs 1,2,4,8,16 --repeats 5
./bench.sh plot results/<batch>
```

The modes, the metrics, the output files and how to read them are described in
[docs/BENCHMARK.md](docs/BENCHMARK.md).

### Without Docker

```bash
pip install -e '.[dev,bench]'
python -m qkdsim -n 1000 [--auth psk] [--eve]   # Alice and Bob in one process
python -m qkdsim.node alice --help              # one party by hand (alice, bob or eve)
pytest                                          # QKDSIM_DOCKER_TESTS=1 also tests Kerberos against a real KDC
```

### Code map

| Module | Contents |
| --- | --- |
| `interfaces.py` | The contracts between components (see [docs/INTERFACES.md](docs/INTERFACES.md)) |
| `alice.py`, `bob.py` | Each side of BB84 (`QKDSender` / `QKDReceiver`), and each party as a process |
| `party.py` | Options, choice of authenticator, coordinated start, measurements |
| `channel.py` | In-memory and TCP channels; `MeteredChannel`, `AuthenticatedChannel` |
| `noauth.py`, `psk.py`, `kerberos.py` | The three authentication modes |
| `quantum.py`, `sifting.py`, `bb84.py`, `codec.py` | The BB84 model, its messages and the pulse links |
| `metrics.py` | Event sinks, timers, memory and network readings |
| `bench/` | The benchmark harness that runs on the host |

## Team

Group of 6 students; deadline 2026-12-18.
