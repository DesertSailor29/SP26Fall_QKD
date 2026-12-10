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

## Running it

Activate Docker Engine (Docker Desktop for instance).

In terminal:

Navigate to krb5 dir and run the setup script to set up keytabs:
```bash
./setup.sh
```
Build containers and check their status with:
```bash
docker compose up -d --build
docker compose ps             # See container status - look for "up"
docker compose logs kdc       # Check if KDC started properly
docker compose logs bob       # Check if Bob is listening
```

Alice connects to KDC and gets ticket-granting ticket with:
```bash
docker compose exec alice kinit     # Enter password "alice"
docker compose exec alice klist     # Look for the ticket "krbtgt"
```

Connect to Bob and run the program with:
```bash
docker compose exec alice python3 src/client.py
```

Additional commands:
```bash
docker compose exec kdc kadmin.local      # Enter KDC admin interface for Kerberos realm
docker compose exec alice kdestroy        # Delete all tickets
```

## Team

Group of 6 students; deadline 21st December 2026.
