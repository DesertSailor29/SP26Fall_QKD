# Security test results, 2026-12-13_1025

| Group | Threat | Test | Expected | Observed | Result |
|---|---|---|---|---|---|
| setup | - | Baseline session, no attack | both sides get the same key | Alice: KEY, confirmed / Bob: KEY, confirmed | PASS |
| config | I1 | Bob's keytab file mode | 600 | 600 | PASS |
| config | I1/S2 | Alice's credential cache file mode | 600 | 600 | PASS |
| config | T7 | MIT krb5 version in alice (libkrb5-3) | >= 1.21.3 | 1.21.3-5+deb13u2 | PASS |
| config | T7 | MIT krb5 version in kdc (krb5-kdc) | >= 1.21.3 | 1.21.3-5+deb13u2 | PASS |
| config | T4 | Alice's tickets use AES (klist -e) | only AES types | aes256-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96  | PASS |
| config | T4 | Bob's keytab holds only AES keys (klist -ke) | only AES types | aes128-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96 | PASS |
| config | T4 | Ticket request with only weak types (rc4-hmac, des3) | refused | refused: kinit: KDC has no support for encryption type while getting initial credentials | PASS |
| mic | T1/T2 | [current (mutual, integrity)] valid message | accepted | accepted | PASS |
| mic | T1/T2 | [current (mutual, integrity)] tampered data | rejected | rejected: Major (393216): A token had an invalid Message Integrity Check (MIC), Minor (100001): Success | PASS |
| mic | T1/T2 | [current (mutual, integrity)] tampered MIC | rejected | rejected: Major (393216): A token had an invalid Message Integrity Check (MIC), Minor (100001): Success | PASS |
| mic | T1/T2 | [current (mutual, integrity)] replayed message | rejected | accepted | FAIL |
| mic | T1/T2 | [current (mutual, integrity)] reordered: later message first | accepted | accepted | PASS |
| mic | T1/T2 | [current (mutual, integrity)] reordered: earlier message last | rejected | accepted | FAIL |
| mic | T1/T2 | [current (mutual, integrity)] after a dropped message | rejected | accepted | FAIL |
| mic | T1/T2 | [current (mutual, integrity)] reflected to its sender | rejected | rejected: Major (393216): A token had an invalid Message Integrity Check (MIC), Minor (2249944333): Packet was replayed in wrong direction | PASS |
| mic | T1/T2 | [current (mutual, integrity)] MIC from another session | rejected | rejected: Major (393216): A token had an invalid Message Integrity Check (MIC), Minor (100001): Success | PASS |
| mic | T1/T2 | [with replay+sequence] valid message | accepted | accepted | PASS |
| mic | T1/T2 | [with replay+sequence] tampered data | rejected | rejected: Major (393216): A token had an invalid Message Integrity Check (MIC), Minor (100001): Success | PASS |
| mic | T1/T2 | [with replay+sequence] tampered MIC | rejected | rejected: Major (393216): A token had an invalid Message Integrity Check (MIC), Minor (100001): Success | PASS |
| mic | T1/T2 | [with replay+sequence] replayed message | rejected | rejected: Major (2): The token was a duplicate of an earlier token, Minor (100001): Success | PASS |
| mic | T1/T2 | [with replay+sequence] reordered: later message first | accepted | rejected: Major (16): An expected per-message token was not received, Minor (100001): Success | FAIL |
| mic | T1/T2 | [with replay+sequence] reordered: earlier message last | rejected | rejected: Major (8): A later token has already been processed, Minor (100001): Success | PASS |
| mic | T1/T2 | [with replay+sequence] after a dropped message | rejected | rejected: Major (16): An expected per-message token was not received, Minor (100001): Success | PASS |
| mic | T1/T2 | [with replay+sequence] reflected to its sender | rejected | rejected: Major (393216): A token had an invalid Message Integrity Check (MIC), Minor (2249944333): Packet was replayed in wrong direction | PASS |
| mic | T1/T2 | [with replay+sequence] MIC from another session | rejected | rejected: Major (393216): A token had an invalid Message Integrity Check (MIC), Minor (100001): Success | PASS |
| mitm | - | Eve only forwards (counts the messages) | both sides get the same key | Alice: KEY, confirmed / Bob: KEY, confirmed / signed messages a2b=3 b2a=3 (each signed message is two frames (data, MIC); each side also sends one handshake token first) | PASS |
| mitm | T1 | Bit flip in Alice's bases (data) | Bob rejects the MIC, no key on either side | Alice: connection closed / Bob: MIC rejected | PASS |
| mitm | T1 | Bit flip in Bob's decision (data) | Alice rejects the MIC, no key on either side | Alice: MIC rejected / Bob: KEY, connection closed | FAIL |
| mitm | T1 | Bit flip in the MIC of Alice's sample | Bob rejects the MIC, no key on either side | Alice: connection closed / Bob: MIC rejected | PASS |
| mitm | T1 | Length prefix changed on Alice's bases | no key on either side | Alice: timeout / Bob: connection closed | PASS |
| mitm | T2 | Alice's bases replayed to Bob | Bob rejects the MIC, no key on either side | Alice: connection closed / Bob: protocol error (KeyError('sample_idx')) | FAIL |
| mitm | T2 | Bob's bases replayed to Alice | Alice rejects the MIC, no key on either side | Alice: protocol error (KeyError: 'qber') / Bob: KEY, connection closed | FAIL |
| mitm | T2 | Alice's sample replayed to Bob | Bob rejects the MIC, no key on either side | Alice: KEY, connection closed / Bob: KEY, protocol error (KeyError('fingerprint')) | FAIL |
| mitm | T2 | Alice's bases reflected back to Alice | Alice rejects the MIC, no key on either side | Alice: MIC rejected / Bob: connection closed | PASS |
| mitm | T2 | Bob's bases reflected back to Bob | Bob rejects the MIC, no key on either side | Alice: connection closed / Bob: MIC rejected | PASS |
