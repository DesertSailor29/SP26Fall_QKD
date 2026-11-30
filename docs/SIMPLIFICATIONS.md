# Simplifications

Every simplification in the simulation is listed here, along with the phase that removes it (if any).
Phases follow the BB84 roadmap: 1 core, 2 authentication, 3 QBER, 4 noise, 5 Eve, 6 error correction,
7 privacy amplification, 8 key confirmation, 9 separate processes.

| # | Simplification | Why it is acceptable | Removed in |
|---|---|---|---|
| 1 | The quantum channel is a model, not a quantum-state simulation. Measuring in the matching basis returns the prepared bit; measuring in the other basis returns a fair coin flip. | These are exactly the BB84 measurement statistics for ideal single photons. | Never (Qiskit could become an optional backend) |
| 2 | No security comes from physics. Eve's measurement will be a function call. | The project studies protocol and authentication behaviour, not physical security. | Never |
| 3 | Ideal single-photon source and detectors: no loss, no multi-photon pulses, no dark counts. | Phase 1 only checks that the protocol logic is correct. | Loss is a later option; decoy states are out of scope |
| 4 | No channel noise. The only eavesdropper is a full intercept-resend Eve (every pulse, random basis); no partial or smarter attacks. | Full intercept-resend gives the textbook ~25% QBER, which is enough to show detection. | 4 (noise), 5 (more attacks) |
| 5 | ~~The classical channel is unauthenticated.~~ It is authenticated by the selected mode: none (baseline), pre-shared key, or Kerberos. Mode `none` stays available as the measurement baseline. | Phase 1 only checked the protocol logic. | 2 (done) |
| 6 | All pulses are sent and measured as one batch before sifting starts. | It matches a fixed-block-size protocol and keeps the code simple. | Never in v1 |
| 7 | The single-process runner (`python -m qkdsim`) runs Alice and Bob as two threads joined by in-memory channels. | Parties still share no state: messages are bytes and pulse arrays are copied. Measurements always use one container per party. | 9 (done: `qkdsim.node`, `run.sh`, `bench.sh`) |
| 8 | Bob announces his bases and Alice replies with the match mask. Alice never reveals her bases directly. | This is a standard sifting variant; Eve learns the same matched positions either way. | Never |
| 9 | The quantum link between containers is a TCP frame holding the prepared bits and bases in the clear. Bob and Eve only pass it to `measure()`. | It is a model of a fibre: the rule is enforced by code discipline, not physics (see #2). | Never |
| 10 | The QBER sample is a fixed share (default 25%) of the sifted key, and the abort threshold is a fixed 11%. No finite-key analysis. | These are the textbook values; finite-key bounds are out of scope. | Never in v1 |
| 11 | Eve sits only on the quantum channel in the Docker setup. She does not tap the classical TCP link, though the protocol treats it as public. | The classical transcript is printed by Alice; that is exactly what Eve could read. | Phase 2 (auth) may add an active classical Eve |
| 12 | PSK mode tags messages with HMAC-SHA256 under a fixed 32-byte pair key, not Wegman–Carter with one-time-pad key. No key is consumed or refilled from QKD output. | It has the same structure (pairwise keys, per-message tag, counter against replay) and the same storage scaling; only the security level (computational instead of information-theoretic) and key consumption differ. The report must say so. | When WS3 adds Wegman–Carter as another `Authenticator` |
| 13 | Kerberos keys are provisioned out of band for every run at a fresh KDC; Alice gets her TGT from a client keytab, not a password. | Keytabs make runs unattended and repeatable; the AS exchange is the same. | Never in v1 |
| 14 | One KDC, no replica, on the same host as the parties, and every container shares that host's CPUs. | Load on the KDC and contention between parties are part of what is measured; on bigger machines the contention is smaller. | Never in v1 |
| 15 | No simulated network latency: containers talk over a Docker bridge (well under 1 ms round trip). Times are mostly CPU and scheduling, not distance. | Round trips are counted separately (`*_round_trips`), so a latency can be added in the analysis (time + round trips × RTT). | Optional: `tc netem` on the containers |
| 16 | No error correction and no privacy amplification: the final key is the sifted key minus the QBER sample. | The authenticated messages of those stages are missing, so the per-session message counts are lower than in a full QKD stack. | 6, 7 |
| 17 | The KDC's traffic is not in the classical-channel byte counts (the Kerberos library talks to the KDC itself). | It is in each container's total network bytes (`net_rx_bytes`, `net_tx_bytes`) and in the KDC's request counts. | Never |
