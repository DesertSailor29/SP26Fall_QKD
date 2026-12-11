# SP26Fall_QKD: BB84 over Kerberos (manual walkthrough)

Semester project (Masters, 1st semester, Fall 2026) on quantum key distribution.

This branch contains only the Kerberos proof of concept: BB84 between Alice and Bob, with the
classical channel authenticated by MIT Kerberos, one Docker container per party. Everything is
in [`krb5/`](krb5/); see [`krb5/README.md`](krb5/README.md) for how to run it.
