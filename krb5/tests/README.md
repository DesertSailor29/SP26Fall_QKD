# Security tests

These tests attack the demo and record what happens, so the security analysis can say
"measured" instead of "expected". The threat IDs (T1, S2, D1, ...) are the ones from the STRIDE
table in the report.

```bash
python3 tests/run_tests.py                 # everything, about 3 minutes
python3 tests/run_tests.py mitm drop       # only some groups
python3 tests/run_tests.py --keep          # leave the containers running afterwards
```

Run it from `krb5/`. It needs only Docker. It starts its own containers under the project name
`qkd-tests`, with a random KDC master password and a random password for Alice. Your `.env` and
the containers of the manual walkthrough are not touched. A Markdown table and a JSON file with
the results go to `tests/results/`.

| Group | Threats | What it does |
|---|---|---|
| `config` | I1, T4, T7 | Checks that the keytab and the credential cache are mode 600, that MIT krb5 is 1.21.3 or later, that tickets and keytab use AES, that a ticket request with only RC4/3DES is refused, and that the KDC requires pre-authentication |
| `mic` | T1, T2 | `mic_check.py` runs both ends of a GSSAPI context in one process and checks what the MIC alone rejects: changed data or MIC, replay, a missing message, reordering, reflection, a MIC from another session. Once with the flags `krb.py` used before, once with the flags it uses now |
| `mitm` | T1, T2 | `eve_proxy.py` sits between Alice and Bob on the classical channel (Alice connects to `eve:5000`). It flips a bit in the data or the MIC, changes the length prefix, replays a message or sends it back to its sender |
| `drop` | T3 | Eve drops one late message and the test records what each side ends with |
| `stolen` | S2, I2 | Eve copies Alice's credential cache and connects to Bob as Alice, then the same with a 1-minute ticket, before and after it expires |
| `kdc` | D1 | Stops the KDC between two sessions, then tries a new `kinit` |
| `skew` | D4 | Runs Alice with her clock 4 and 6 minutes ahead (`faketime`), because all containers share the host clock |

`compose.test.yaml` adds the fourth container (`eve`, no keytab and no tickets), mounts this
folder at `/tests` and sets `QKD_TIMEOUT=8`, so a dropped message fails after 8 seconds and not
30.

The other files here, `test_bb84.py` and `test_protocol.py`, are the protocol tests. They run in their
own container, see "Tests" in [`../README.md`](../README.md).

## What the tests found

There are two full runs in `results/`. On 2026-12-13, Alice still announced her bases first. On
2026-12-17 the tests ran again on the corrected code, in which Bob announces first. All findings
below are the same in both runs. The second run also has two new checks for pre-authentication.

- **Replay, reordering and missing messages were not detected by the MIC.** `krb.py` asked
  GSSAPI only for mutual authentication and integrity, and MIT krb5 then turns the sequence
  checks off. A replayed message was stopped only because its JSON had the wrong fields, and
  when Alice's sample was replayed both sides still ended with a key. `krb.py` now also asks for
  `replay_detection` and `out_of_sequence_detection`, and the copy is rejected as a duplicate
  token. The run before the fix is kept in `results/before_fix_mic_mitm.md`.
- **T3 is real.** If Bob's ACCEPT/ABORT decision is dropped, Bob keeps a key and Alice times out
  with none. If one of the two fingerprint messages is dropped, both have the key but at least
  one side never gets the confirmation.
- **A stolen cache works.** Bob accepts Eve as Alice for as long as the ticket is valid (10 h
  here). After the ticket ends, Eve's own library refuses it, but with her clock set back Bob
  still accepts it: Bob allows the 5-minute clock skew on the ticket end time as well.
- **The KDC is only needed to log in.** With a cached service ticket a session works while the
  KDC is down. A new `kinit` fails.
- **Clock skew:** +4 minutes works and +6 minutes is refused, as the 300 s default says. But if
  Alice also runs `kinit` with the wrong clock, the session works, because the MIT client
  corrects its clock from the KDC's reply (`kdc_timesync`).
