# BB84 over Kerberos, by hand

Alice and Bob run BB84 to agree on a secret key. BB84 only works if the **classical channel**
(where they compare bases and estimate the error rate) is authenticated. Here, real MIT Kerberos
does that authentication:
- Alice proves who she is with a Kerberos ticket, and Bob proves who he is with his service key
  (mutual authentication).
- Every classical message then carries a MIC: a checksum keyed with the Kerberos session key. A
  changed, repeated or reordered message is rejected. The messages are signed, not encrypted.

You set up Kerberos and start the BB84 run yourself, so every step is visible.

## What is in this folder

| Path | What it is |
|---|---|
| `compose.yaml` | Three containers: `kdc`, `bob` and `alice`, plus two volumes: `kdc-data` (the Kerberos database) and `keytabs` (Bob's key) |
| `kdc/` | The KDC image (MIT `krb5kdc` + `kadmind`) and its config. The realm is `PROJECT.TEST` |
| `app/bb84.py` | The BB84 functions: prepare, measure, Eve's intercept-resend, sift, QBER sample, fingerprint |
| `app/krb.py` | The Kerberos handshake, plus sending and receiving signed (MIC) messages |
| `app/alice.py` | Alice: connects to Bob, authenticates, sends qubits and runs the protocol. Started by you |
| `app/bob.py` | Bob: listens from the start, on port 5000 (classical channel) and port 5001 ("quantum" link) |
| `app/Dockerfile`, `app/krb5.conf` | The one image that Alice and Bob share |
| `tests/` | The protocol tests, with their own KDC in one throwaway container, and the security tests, where Eve attacks the real containers (see [Tests](#tests)) |

The "quantum" link is a plain TCP connection that carries (bit, basis) pairs. It is not
authenticated, because a real quantum channel cannot be either; BB84 detects tampering there
through the error rate.

Bob announces his bases first, and Alice answers with hers. The order matters: Alice's bases must
stay secret until Bob has measured. Otherwise Eve could hold the pulses back, read the bases off the
classical channel (it is signed, not secret), and measure every pulse without causing an error.

## What you need

Docker with the compose plugin (`docker compose version`). Nothing else: Python, Kerberos and
everything else live in the containers. Run all commands from this folder (`krb5/`).

## Step 0: once, set the KDC master password

```bash
cp .env.example .env
```

Edit `KDC_MASTER_PASSWORD` in `.env`. It protects the KDC database; it is not Alice's password.
`.env` is ignored by git.

## Step 1: start the containers

```bash
docker compose up -d --build
docker compose logs bob
```

Bob is waiting, but he has no key yet:

```
Bob (bob/localhost@PROJECT.TEST), keytab /keytabs/bob.keytab (not there yet)
Listening: classical channel on port 5000, quantum link on port 5001
```

## Step 2: create the principals and Bob's keytab

Open the Kerberos admin shell in the KDC:

```bash
docker compose exec kdc kadmin.local
```

Then, at the `kadmin.local:` prompt:

```
addprinc alice
addprinc -randkey bob/localhost
ktadd -k /keytabs/bob.keytab bob/localhost
listprincs
quit
```

- `addprinc alice` creates Alice's user principal. You choose her password. Take a long random one:
  whoever records a login can try to guess the password offline.
- `addprinc -randkey bob/localhost` creates Bob's service principal, with a random key nobody types.
- `ktadd` writes Bob's key into the keytab in the shared `keytabs` volume, where Bob reads it.
- `listprincs` should list `alice@PROJECT.TEST` and `bob/localhost@PROJECT.TEST`.

The KDC requires pre-authentication for every principal created here (`default_principal_flags` in
`kdc/config/kdc.conf`): Alice has to prove that she knows her password before the KDC sends anything
encrypted with it. An Alice from before this setting was added keeps her old flags. For her, run
`modprinc +requires_preauth alice` once, or start over (step 5).

## Step 3: log in as Alice

```bash
docker compose exec alice kinit alice
docker compose exec alice klist
```

`kinit` asks for Alice's password and gets her a ticket-granting ticket. `klist` shows it:

```
Default principal: alice@PROJECT.TEST

Valid starting     Expires            Service principal
12/11/26 08:15:45  12/11/26 18:15:45  krbtgt/PROJECT.TEST@PROJECT.TEST
```

## Step 4: run BB84

Watch Bob's side in a second terminal:

```bash
docker compose logs -f bob
```

Then start Alice:

```bash
docker compose exec alice python3 alice.py
```

```
Connecting to Bob's classical channel at bob:5000
Kerberos: authenticated as alice@PROJECT.TEST to bob/localhost@PROJECT.TEST (mutual authentication OK, every classical message now carries a MIC)
Alice bits            01010100110101111001...  (1000)
Alice bases           11110100001110010010...  (1000)
Sent 1000 qubits over the quantum link to bob:5001
Bob bases             00101111111001111010...  (1000)
Alice sifted          01010011000111010110...  (503)
QBER on 125 sample bits: 0.0% (threshold 11%)
Final key (Alice)     10100011010101101001...  (378)
ACCEPT
Alice key fingerprint: edc76f4c7d76e3b7
Bob key fingerprint:   edc76f4c7d76e3b7
Keys match: True
```

Bob prints the same steps from his side. The fingerprint is a short SHA-256 of the key, so the two
keys can be compared without printing them. `klist` now also shows a service ticket for
`bob/localhost@PROJECT.TEST`.

### With Eve

```bash
docker compose exec alice python3 alice.py --eve
```

Eve measures every qubit in a random basis and resends what she saw. Half the time she picks the
wrong basis, so about 25% of the sifted bits are wrong, and both sides abort:

```
Eve intercepts the quantum link (intercept-resend)
...
QBER on 124 sample bits: 21.8% (threshold 11%)
ABORT: QBER above the threshold, the quantum link was likely eavesdropped
```

### Options

| Option | Meaning |
|---|---|
| `-n N` | the number of pulses (default 1000, minimum 20) |
| `--eve` | put Eve on the quantum link |

## Step 5: start over

```bash
docker compose down -v
```

`-v` also deletes the two volumes, so the KDC database and Bob's keytab are gone. The next
`docker compose up -d --build` starts again at step 1. Without `-v`, the principals and the keytab
are kept, and after the containers start again you only need `kinit alice` (step 3).

## Tests

There are two sets. The protocol tests take about 15 seconds:

```bash
docker build -t qkd-krb5-tests -f tests/Dockerfile .
docker run --rm qkd-krb5-tests
```

The tests run `alice.py` and `bob.py` against a real MIT KDC inside one container. They do not touch
the containers or volumes from the steps above, and they need no `.env`. The attacker is a proxy
between Alice and Bob. `tests/test_protocol.py` covers:

| Scenario | Expected result | Test |
|---|---|---|
| Normal run | QBER 0%, both sides have the same key | `test_normal_run_gives_both_the_same_key` |
| Eve measures and resends every pulse | QBER about 25%, both sides abort | `test_intercept_resend_is_detected` |
| Eve holds the pulses back and waits for the bases | She sees no bases in time, has to guess, and is detected | `test_eve_cannot_wait_for_the_bases` |
| A classical message is changed | Bob rejects it | `test_changed_message_is_rejected_by_bob` |
| Bob's ABORT is replaced by ACCEPT | Alice rejects it | `test_eve_cannot_turn_bobs_abort_into_accept` |
| An old message is sent again with its valid MIC | Bob rejects it | `test_replayed_message_is_rejected` |
| Alice has no ticket | Clear Kerberos error, no session | `test_no_ticket_no_session` |
| Bob gets nonsense, a huge frame, too few pulses or nothing on the quantum link | Only that session fails, the next one works | `test_bad_pulses_end_only_that_session` |
| A huge frame arrives before the login | Bob hangs up at once, the next session works | `test_huge_frame_before_the_login_is_refused` |
| A session fails while Alice's pulses are still waiting | Bob does not use them in the next session | `test_pulses_of_a_failed_session_are_not_used_in_the_next` |

`tests/test_bb84.py` checks the BB84 functions on their own.

The security tests attack the real containers: Eve changes, replays and drops messages, steals a
ticket, stops the KDC and shifts a clock. They take about 3 minutes and need Python on the host. See
[`tests/README.md`](tests/README.md).

```bash
python3 tests/run_tests.py
```

## If it fails

| What you see | Why | Fix |
|---|---|---|
| Alice: `Kerberos error: ... No Kerberos credentials available` | Alice has no ticket, or it expired (10 hours) | `docker compose exec alice kinit alice` |
| Bob: `No keytab at /keytabs/bob.keytab yet`; Alice: `the other side closed the connection` | Step 2 not done | Do step 2 |
| `kinit: Client 'alice@PROJECT.TEST' not found in Kerberos database` | `addprinc alice` not done, or the database was wiped with `down -v` | Do step 2 again |
| Alice: `Network error: ... Name or service not known` or `Connection refused` | Bob is not running | `docker compose ps`, `docker compose logs bob` |
| `Set KDC_MASTER_PASSWORD in .env` | No `.env` | Step 0 |
| `ABORT: message rejected, MIC check failed` | A classical message was changed, repeated or reordered after it was signed | This is the protection working |
| Bob: `the other side announced ... bytes, the limit is ...` | Someone sent a frame that is too big, or `-n` is above about 2 million | This is the protection working; use a smaller `-n` |
| `Clock skew too great` | The clocks differ by more than 5 minutes | All containers use the host clock; fix the host's time |
