"""Security tests for the Kerberos-authenticated BB84 demo. Run from krb5/ on the host:

    python3 tests/run_tests.py            # all groups
    python3 tests/run_tests.py mic mitm   # only some groups
    python3 tests/run_tests.py --keep     # leave the containers running afterwards

Groups (threat IDs from the security analysis):
    config   I1, T4, T7  file modes, krb5 version, encryption types, weak types refused,
                         pre-authentication required
    mic      T1, T2      what the GSSAPI MIC catches on its own (mic_check.py)
    mitm     T1, T2      Eve tampers with, replays, reflects messages on the wire (eve_proxy.py)
    drop     T3          Eve drops a late message: what does each side end with?
    stolen   S2, I2      Eve uses a copy of Alice's credential cache
    kdc      D1          the KDC goes down between two sessions
    skew     D4          Alice's clock is ahead of Bob's

It uses its own compose project (qkd-tests), a random KDC master password and a random password
for Alice, and needs nothing but Docker. Results go to the terminal and to tests/results/.
"""

import argparse
import datetime
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # krb5/
PROJECT = "qkd-tests"
COMPOSE = ["docker", "compose", "-p", PROJECT, "-f", "compose.yaml", "-f", "tests/compose.test.yaml"]
ENV_VARS = {"KDC_MASTER_PASSWORD": secrets.token_urlsafe(16)}
ALICE_PW = secrets.token_urlsafe(16)
TIMEOUT = 8  # QKD_TIMEOUT in compose.test.yaml

results = []  # dicts: group, test, threat, expected, observed, ok, notes


# ---------------------------------------------------------------- docker helpers

def sh(args, input=None, check=False, timeout=180):
    p = subprocess.run(args, cwd=ROOT, input=input, capture_output=True, text=True,
                       env={**os.environ, **ENV_VARS}, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed ({p.returncode}):\n{p.stdout}\n{p.stderr}")
    return p.returncode, p.stdout + p.stderr


def dc(*args, **kw):
    return sh(COMPOSE + list(args), **kw)


def ex(service, cmd, env=None, input=None, timeout=120):
    """docker compose exec -T <service> sh -c <cmd>"""
    flags = []
    for k, v in (env or {}).items():
        flags += ["-e", f"{k}={v}"]
    return dc("exec", "-T", *flags, service, "sh", "-c", cmd, input=input, timeout=timeout)


def copy_file(src_service, src_path, dst_service, dst_path):
    _, data = dc("exec", "-T", src_service, "base64", src_path, check=True)
    ex(dst_service, f"base64 -d > {dst_path} && chmod 600 {dst_path}", input=data)


def kinit_alice(extra="", prefix=""):
    return ex("alice", f"{prefix} kinit {extra} alice", input=ALICE_PW + "\n")


def bob_sessions():
    _, out = dc("logs", "--no-log-prefix", "bob")
    return out.split("=== Alice connected")[1:]


def bob_session_after(n_before):
    """Bob's log for the first session that started after n_before sessions, once it is over."""
    deadline = time.time() + 4 * TIMEOUT + 10
    while time.time() < deadline:
        sessions = bob_sessions()
        if len(sessions) > n_before and "session over" in sessions[n_before]:
            return sessions[n_before]
        time.sleep(0.5)
    sessions = bob_sessions()
    return sessions[n_before] if len(sessions) > n_before else "(Bob saw no session)"


def run_alice(service="alice", args="", prefix="", env=None):
    """Run one BB84 session from `service`; return (alice output, bob output)."""
    n = len(bob_sessions())
    _, out = ex(service, f"cd /app && {prefix} python3 alice.py {args}", env=env)
    return out, bob_session_after(n)


# ---------------------------------------------------------------- outcome parsing

def outcome(text, who):
    """Summarise what one side ended with."""
    o = []
    if f"Final key ({who})" in text:
        o.append("KEY")
    if "Keys match: True" in text:
        o.append("confirmed")
    if "MIC check failed" in text:
        o.append("MIC rejected")
    if "Clock skew too great" in text:
        o.append("clock skew rejected")
    elif "expired" in text.lower():
        o.append("expired rejected")
    elif "Kerberos error" in text:
        o.append("Kerberos error")
    if "timed out" in text:
        o.append("timeout")
    if "closed the connection" in text:
        o.append("connection closed")
    if "unexpected message" in text or "Traceback" in text:
        m = re.search(r"(KeyError|ValueError|JSONDecodeError|TypeError)[^\n]*", text)
        o.append("protocol error" + (f" ({m.group(0)[:60]})" if m else ""))
    if "QBER above" in text:
        o.append("QBER abort")
    return ", ".join(o) or "nothing (no key)"


def has_key(text, who):
    return f"Final key ({who})" in text


def record(group, test, threat, expected, observed, ok, notes=""):
    results.append(dict(group=group, test=test, threat=threat, expected=expected,
                        observed=observed, ok=ok, notes=notes))
    mark = "PASS" if ok else "FAIL" if ok is False else "INFO"
    print(f"  [{mark}] {test}\n         expected: {expected}\n         observed: {observed}"
          + (f"\n         note: {notes}" if notes else ""), flush=True)


def kerberos_reason(text, n=90):
    """' (the Kerberos error message)', or '' when there was none."""
    m = re.search(r"Kerberos error: (.*)", text)
    return f" ({' '.join(m.group(1).split())[:n]})" if m else ""


# ---------------------------------------------------------------- setup

def setup():
    print("Building and starting the containers (project qkd-tests) ...", flush=True)
    dc("down", "-v", timeout=120)
    dc("up", "-d", "--build", check=True, timeout=900)
    for _ in range(60):
        rc, _ = ex("kdc", "kadmin.local -q listprincs")
        if rc == 0:
            break
        time.sleep(1)
    ex("kdc", f"kadmin.local -q 'addprinc -pw {ALICE_PW} alice'")
    ex("kdc", "kadmin.local -q 'addprinc -randkey bob/localhost'")
    ex("kdc", "kadmin.local -q 'ktadd -k /keytabs/bob.keytab bob/localhost'")
    rc, out = kinit_alice()
    if rc != 0:
        raise RuntimeError(f"kinit alice failed: {out}")
    a, b = run_alice()
    ok = has_key(a, "Alice") and "Keys match: True" in a and has_key(b, "Bob")
    record("setup", "Baseline session, no attack", "-", "both sides get the same key",
           f"Alice: {outcome(a, 'Alice')} | Bob: {outcome(b, 'Bob')}", ok)
    if not ok:
        print(a, b)
        raise RuntimeError("the baseline session failed, stopping")


# ---------------------------------------------------------------- groups

def test_config():
    print("\n== config (I1, T4, T7)", flush=True)
    _, mode = ex("bob", "stat -c %a /keytabs/bob.keytab")
    record("config", "Bob's keytab file mode", "I1", "600", mode.strip(), mode.strip() == "600")
    _, mode = ex("alice", "stat -c %a /tmp/krb5cc_alice")
    record("config", "Alice's credential cache file mode", "I1/S2", "600", mode.strip(),
           mode.strip() == "600")

    for svc, pkg in (("alice", "libkrb5-3"), ("kdc", "krb5-kdc")):
        _, ver = ex(svc, f"dpkg-query -W -f '${{Version}}' {pkg}")
        rc, _ = ex(svc, f"dpkg --compare-versions '{ver.strip()}' ge 1.21.3")
        record("config", f"MIT krb5 version in {svc} ({pkg})", "T7", ">= 1.21.3", ver.strip(),
               rc == 0)

    _, kl = ex("alice", "klist -e")
    etypes = sorted(set(re.findall(r"Etype \(skey, tkt\): ([^\n]+)", kl)))
    ok = bool(etypes) and all("aes" in e and "des" not in e.replace("aes", "")
                              and "rc4" not in e for e in etypes)
    record("config", "Alice's tickets use AES (klist -e)", "T4", "only AES types",
           "; ".join(etypes) or kl.strip()[:200], ok)

    _, kt = ex("bob", "klist -ke /keytabs/bob.keytab")
    kt_types = sorted(set(re.findall(r"\(([^)]+)\)\s*$", kt, re.M)))
    ok = bool(kt_types) and all(t.startswith("aes") for t in kt_types)
    record("config", "Bob's keytab holds only AES keys (klist -ke)", "T4", "only AES types",
           ", ".join(kt_types) or kt.strip()[:200], ok)

    weak = ("[libdefaults]\\n default_realm = PROJECT.TEST\\n"
            " permitted_enctypes = rc4-hmac des3-cbc-sha1\\n"
            " default_tkt_enctypes = rc4-hmac des3-cbc-sha1\\n"
            " default_tgs_enctypes = rc4-hmac des3-cbc-sha1\\n"
            "[realms]\\n PROJECT.TEST = {\\n  kdc = kdc\\n }\\n")
    ex("alice", f"printf '{weak}' > /tmp/weak.conf")
    rc, out = ex("alice", "kinit alice", input=ALICE_PW + "\n",
                 env={"KRB5_CONFIG": "/tmp/weak.conf", "KRB5CCNAME": "FILE:/tmp/krb5cc_weak"})
    record("config", "Ticket request with only weak types (rc4-hmac, des3)", "T4",
           "refused", "refused: " + " ".join(out.split())[-160:] if rc else "TICKET ISSUED",
           rc != 0)

    # Without pre-authentication anyone can ask for a reply encrypted with Alice's password key
    # and guess the password offline. The setup above uses the plain `addprinc` of the README.
    _, princ = ex("kdc", "kadmin.local -q 'getprinc alice'")
    attributes = re.search(r"Attributes:(.*)", princ)
    attributes = attributes.group(1).strip() if attributes else "?"
    record("config", "Alice's principal requires pre-authentication (getprinc)", "I1",
           "REQUIRES_PRE_AUTH", attributes or "no attributes", "REQUIRES_PRE_AUTH" in attributes)
    _, out = ex("alice", "kinit alice", input=ALICE_PW + "\n",
                env={"KRB5_TRACE": "/dev/stderr", "KRB5CCNAME": "FILE:/tmp/krb5cc_trace"})
    refused = re.search(r"-1765328359/[^\n]*", out)
    record("config", "First login request, sent without proof of the password", "I1",
           "the KDC refuses and asks for pre-authentication",
           "refused: " + refused.group(0) if refused else "REPLY SENT", bool(refused))


def test_mic():
    print("\n== mic (T1, T2): GSSAPI MIC on its own", flush=True)
    copy_file("alice", "/tmp/krb5cc_alice", "bob", "/tmp/alice_cc_for_mic_check")
    rc, out = ex("bob", "python3 /tests/mic_check.py",
                 env={"KRB5CCNAME": "FILE:/tmp/alice_cc_for_mic_check"})
    ex("bob", "rm -f /tmp/alice_cc_for_mic_check")
    line = next((x for x in out.splitlines() if x.startswith("{")), None)
    if rc != 0 or line is None:
        record("mic", "mic_check.py", "T1/T2", "runs", out.strip()[-400:], False)
        return
    data = json.loads(line)
    for flagset, checks in data.items():
        print(f"  flags: {flagset} -> granted {checks.pop('flags granted')}")
        for check, verdict in checks.items():
            if check == "valid message":
                expected, ok = "accepted", verdict == "accepted"
            else:
                expected, ok = "rejected", verdict.startswith("rejected")
            # The old flag set is kept as a reference: its failures are the reason for the fix,
            # so they are observations, not failures of the current code.
            if flagset.startswith("mutual+integrity only") and not ok:
                ok = None
            record("mic", f"[{flagset}] {check}", "T1/T2", expected, verdict, ok)


MITM = [
    # (test name, threat, mode, direction, index, who must reject)
    ("Bit flip in Alice's bases (data)", "T1", "tamper-data", "a2b", 0, "Bob"),
    ("Bit flip in Bob's decision (data)", "T1", "tamper-data", "b2a", 1, "Alice"),
    ("Bit flip in the MIC of Alice's sample", "T1", "tamper-mic", "a2b", 1, "Bob"),
    ("Length prefix changed on Alice's bases", "T1", "length", "a2b", 0, None),
    ("Alice's bases replayed to Bob", "T2", "replay", "a2b", 0, "Bob"),
    ("Bob's bases replayed to Alice", "T2", "replay", "b2a", 0, "Alice"),
    ("Alice's sample replayed to Bob", "T2", "replay", "a2b", 1, "Bob"),
    ("Alice's bases reflected back to Alice", "T2", "reflect", "a2b", 0, "Alice"),
    ("Bob's bases reflected back to Bob", "T2", "reflect", "b2a", 0, "Bob"),
]


def through_eve(mode, direction, index):
    """One session Alice -> Eve (proxy) -> Bob. Returns (alice, bob, eve) outputs."""
    proxy = subprocess.Popen(
        COMPOSE + ["exec", "-T", "eve", "python3", "/tests/eve_proxy.py", "--mode", mode,
                   "--dir", direction, "--index", str(index)],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env={**os.environ, **ENV_VARS})
    line = proxy.stdout.readline()  # "[eve] listening ..."
    if "listening" not in line:
        proxy.kill()
        raise RuntimeError(f"Eve's proxy did not start: {line}")
    a, b = run_alice(args="--bob eve:5000")
    try:
        rest, _ = proxy.communicate(timeout=4 * TIMEOUT)
    except subprocess.TimeoutExpired:
        proxy.kill()
        ex("eve", "pkill -f eve_proxy.py")
        rest, _ = proxy.communicate()
    return a, b, line + rest


def test_mitm():
    print("\n== mitm (T1, T2): Eve on the classical channel", flush=True)
    a, b, e = through_eve("none", "a2b", 0)
    summary = re.search(r"SUMMARY (.*)", e)
    record("mitm", "Eve only forwards (counts the messages)", "-",
           "both sides get the same key", f"Alice: {outcome(a, 'Alice')} | Bob: "
           f"{outcome(b, 'Bob')} | {summary.group(1) if summary else e.strip()[-200:]}",
           has_key(a, "Alice") and has_key(b, "Bob") and "Keys match: True" in a,
           "each signed message is two frames (data, MIC); each side also sends one handshake "
           "token first")
    for name, threat, mode, d, k, rejecter in MITM:
        a, b, e = through_eve(mode, d, k)
        keys = {"Alice": has_key(a, "Alice"), "Bob": has_key(b, "Bob")}
        note = ""
        if rejecter:
            text = a if rejecter == "Alice" else b
            other = "Bob" if rejecter == "Alice" else "Alice"
            if mode == "replay":
                # The genuine first copy was processed normally; only the copy must fail.
                ok = "MIC check failed" in text and "duplicate" in text
                expected = f"{rejecter} rejects the copy as a duplicate token"
            else:
                ok = "MIC check failed" in text and not keys[rejecter]
                expected = f"{rejecter} rejects the MIC and has no key"
            if keys[other] and mode != "replay":
                note = (f"{other} already had the key when the attacked message was sent, "
                        "the same asymmetry as T3")
        else:
            ok = not any(keys.values())
            expected = "no key on either side"
        record("mitm", name, threat, expected,
               f"Alice: {outcome(a, 'Alice')} | Bob: {outcome(b, 'Bob')}", ok, note)


DROPS = [
    ("Bob's QBER decision (b2a 1) dropped", "b2a", 1),
    ("Alice's fingerprint (a2b 2, her last message) dropped", "a2b", 2),
    ("Bob's fingerprint reply (b2a 2, his last message) dropped", "b2a", 2),
]


def test_drop():
    print("\n== drop (T3): a late message never arrives", flush=True)
    for name, d, k in DROPS:
        a, b, _ = through_eve("drop", d, k)
        ka, kb = has_key(a, "Alice"), has_key(b, "Bob")
        record("drop", name, "T3", "observe: does one side keep a key the other does not have?",
               f"Alice: {outcome(a, 'Alice')} | Bob: {outcome(b, 'Bob')}", None,
               "ASYMMETRIC: one side has a key, the other has none" if ka != kb else
               "both sides have a key, but at least one has no confirmation" if ka and kb and
               "Keys match: True" not in a else "")


def test_stolen():
    print("\n== stolen (S2, I2): Eve copies Alice's credential cache", flush=True)
    ex("eve", "rm -f /tmp/krb5cc_eve")
    a, b = run_alice(service="eve")
    record("stolen", "Eve without any ticket", "S2", "Bob refuses, no key",
           f"Eve: {outcome(a, 'Alice')} | Bob: {outcome(b, 'Bob')}", not has_key(b, "Bob"))

    copy_file("alice", "/tmp/krb5cc_alice", "eve", "/tmp/krb5cc_eve")
    a, b = run_alice(service="eve")
    who = re.search(r"authenticated (\S+) as", b)
    record("stolen", "Eve with a copy of Alice's cache (10 h ticket)", "S2/I2",
           "Bob accepts Eve as Alice and they agree a key",
           f"Bob authenticated: {who.group(1) if who else '?'} | Eve: {outcome(a, 'Alice')} | "
           f"Bob: {outcome(b, 'Bob')}",
           bool(who) and who.group(1).startswith("alice@") and "Keys match: True" in a)

    # short ticket: 1 minute
    life = 60
    rc, out = kinit_alice(extra=f"-l {life}s")
    a, b = run_alice()  # gets the service ticket for Bob into the cache
    copy_file("alice", "/tmp/krb5cc_alice", "eve", "/tmp/krb5cc_eve")
    _, kl = ex("eve", "klist")
    a, b = run_alice(service="eve")
    record("stolen", "Eve with a copy of a 1-minute ticket, before it expires", "S2",
           "Bob accepts Eve as Alice", f"Eve: {outcome(a, 'Alice')} | Bob: {outcome(b, 'Bob')}",
           has_key(b, "Bob"))
    print(f"  waiting {life + 10} s for the ticket to expire ...", flush=True)
    time.sleep(life + 10)
    a, b = run_alice(service="eve")
    record("stolen", "Same stolen ticket, 10 s after it expired", "S2", "refused, no key",
           f"Eve: {outcome(a, 'Alice')}{kerberos_reason(a, 90)} | Bob: {outcome(b, 'Bob')}",
           not has_key(b, "Bob"))
    # Eve sets her own clock back so her library still thinks the ticket is valid.
    a, b = run_alice(service="eve", prefix="faketime -f -90")
    record("stolen", "Same expired ticket, Eve's clock set back 90 s", "S2",
           "observe: Bob allows 5 min clock skew, also on the ticket end time",
           f"Eve: {outcome(a, 'Alice')} | Bob: {outcome(b, 'Bob')} "
           f"{kerberos_reason(b, 90)}", None,
           "ACCEPTED: an expired ticket still works for up to the 5 min skew after it ends"
           if has_key(b, "Bob") else "refused")
    ex("eve", "rm -f /tmp/krb5cc_eve")
    kinit_alice()


def test_kdc():
    print("\n== kdc (D1): the KDC goes down", flush=True)
    kinit_alice()
    run_alice()  # make sure the service ticket for Bob is cached
    dc("stop", "kdc")
    try:
        a, b = run_alice()
        record("kdc", "KDC stopped, Alice has a cached service ticket", "D1",
               "the session still works", f"Alice: {outcome(a, 'Alice')} | Bob: "
               f"{outcome(b, 'Bob')}", has_key(a, "Alice") and has_key(b, "Bob"))
        ex("alice", "kdestroy")
        rc, out = kinit_alice()
        record("kdc", "KDC stopped, Alice logs in again (kinit)", "D1", "fails",
               "fails: " + " ".join(out.split())[-120:] if rc else "TICKET ISSUED", rc != 0)
        a, b = run_alice()
        record("kdc", "KDC stopped, Alice has no ticket at all", "D1", "no session, no key",
               f"Alice: {outcome(a, 'Alice')}{kerberos_reason(a, 90)} | Bob: "
               f"{outcome(b, 'Bob')}", not has_key(a, "Alice"))
    finally:
        dc("start", "kdc")
        for _ in range(30):
            rc, _ = kinit_alice()
            if rc == 0:
                break
            time.sleep(1)


def test_skew():
    print("\n== skew (D4): Alice's clock runs ahead", flush=True)
    kinit_alice()
    run_alice()  # service ticket cached, so only Bob's clock check is tested
    for shift, expect_ok in ((240, True), (360, False)):
        a, b = run_alice(prefix=f"faketime -f +{shift}")
        ok = has_key(b, "Bob") if expect_ok else not has_key(b, "Bob")
        record("skew", f"Alice's clock +{shift // 60} min, ticket from before", "D4",
               "works" if expect_ok else "Bob refuses (default clockskew 300 s)",
               f"Alice: {outcome(a, 'Alice')} | Bob: {outcome(b, 'Bob')} "
               f"{kerberos_reason(b, 80)}", ok)
    # Alice logs in with the wrong clock as well
    ex("alice", "kdestroy")
    kinit_alice(prefix="faketime -f +360")
    a, b = run_alice(prefix="faketime -f +360")
    record("skew", "Alice's clock +6 min, and kinit also run with that clock", "D4",
           "observe: MIT clients learn the KDC's time offset at kinit (kdc_timesync)",
           f"Alice: {outcome(a, 'Alice')} | Bob: {outcome(b, 'Bob')} "
           f"{kerberos_reason(b, 80)}", None,
           "ACCEPTED: the client corrected its clock from the KDC reply" if has_key(b, "Bob")
           else "refused")
    ex("alice", "kdestroy")
    kinit_alice()


GROUPS = {"config": test_config, "mic": test_mic, "mitm": test_mitm, "drop": test_drop,
          "stolen": test_stolen, "kdc": test_kdc, "skew": test_skew}


# ---------------------------------------------------------------- report

def write_report():
    out_dir = ROOT / "tests" / "results"
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H%M")
    (out_dir / f"results_{stamp}.json").write_text(json.dumps(results, indent=2))
    lines = [f"# Security test results, {stamp}", "",
             "| Group | Threat | Test | Expected | Observed | Result |",
             "|---|---|---|---|---|---|"]
    for r in results:
        res = "PASS" if r["ok"] else "FAIL" if r["ok"] is False else "INFO"
        obs = r["observed"] + (f" ({r['notes']})" if r["notes"] else "")
        lines.append(f"| {r['group']} | {r['threat']} | {r['test']} | {r['expected']} | "
                     f"{obs.replace('|', '/')} | {res} |")
    path = out_dir / f"results_{stamp}.md"
    path.write_text("\n".join(lines) + "\n")
    n_pass = sum(r["ok"] is True for r in results)
    n_fail = sum(r["ok"] is False for r in results)
    print(f"\n{n_pass} passed, {n_fail} failed, {len(results) - n_pass - n_fail} observations")
    print(f"Report: {path.relative_to(ROOT)}")
    return n_fail


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("groups", nargs="*", help=f"any of: {', '.join(GROUPS)} (default all)")
    parser.add_argument("--keep", action="store_true", help="keep the containers afterwards")
    args = parser.parse_args()
    unknown = set(args.groups) - set(GROUPS)
    if unknown:
        parser.error(f"unknown group(s): {', '.join(unknown)}")
    try:
        setup()
        for name in args.groups or GROUPS:
            GROUPS[name]()
    finally:
        failed = write_report()
        if not args.keep:
            dc("down", "-v", timeout=120)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
