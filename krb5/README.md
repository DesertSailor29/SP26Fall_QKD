# BB84 over Kerberos, by hand

BB84 between Alice and Bob, with the classical channel authenticated by real MIT Kerberos.
Three containers: `kdc`, `bob` and `alice`. You do the Kerberos setup and start the BB84 run
yourself, so every step is visible.

- `app/bb84.py`: the BB84 functions: prepare, measure, Eve, sift, QBER and fingerprint
- `app/krb.py`: the GSSAPI handshake (mutual authentication) and a MIC on every classical message
- `app/alice.py`, `app/bob.py`: the two parties. Port 5000 is the classical channel and port 5001
  the "quantum" link, which is not authenticated.

All commands run from this folder (`krb5/`) and need Docker with the compose plugin.

## 0. Once: the KDC master password

```bash
cp .env.example .env      # then edit KDC_MASTER_PASSWORD in .env
```

## 1. Start the containers

```bash
docker compose up -d --build
docker compose logs bob   # "Listening ...", keytab "(not there yet)"
```

## 2. Create the principals and Bob's keytab (in the KDC)

```bash
docker compose exec kdc kadmin.local
```

Inside `kadmin.local`:

```
addprinc alice                                    # choose alice's password
addprinc -randkey bob/localhost                   # Bob's service principal, random key
ktadd -k /keytabs/bob.keytab bob/localhost        # export Bob's key to the shared keytab volume
listprincs
quit
```

## 3. Log in as Alice

```bash
docker compose exec alice kinit alice     # enter alice's password
docker compose exec alice klist           # shows the ticket krbtgt/PROJECT.TEST@PROJECT.TEST
```

## 4. Run BB84

```bash
docker compose logs -f bob                        # second terminal: Bob's side
docker compose exec alice python3 alice.py        # keys match
docker compose exec alice python3 alice.py --eve  # QBER ~25%, both abort
docker compose exec alice python3 alice.py -n 5000
```

After `klist` you also see the service ticket `bob/localhost@PROJECT.TEST`.

## 5. Start over

```bash
docker compose down -v    # -v also deletes the KDC database and the keytab
```
