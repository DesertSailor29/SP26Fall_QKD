"""Aggregate a qkdsim benchmark batch (runs.csv) into one row per mode x pairs x round:
mean over repeats and 95% Student-t confidence interval of each metric.
Only runs where every session succeeded and every key matched are used.
Usage: python aggregate.py <batch_dir> <out.json>
"""
import csv, json, math, statistics, sys
from pathlib import Path

T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228]
LABEL = {"none": "None", "psk-hmac": "PSK (HMAC)",
         "kerberos-mic": "Kerberos (MIC)", "kerberos-wrap": "Kerberos (wrap)"}
ORDER = list(LABEL)


def f(r, *cols):
    s = 0.0
    for c in cols:
        v = r.get(c, "")
        if v == "":
            return None
        s += float(v)
    return s


def session_start(r):
    return 0.0 if r["round"] == "0" else f(r, "alice_t_start_ns_mean")


def ratio(a, b):
    return None if a is None or not b else a / b


METRICS = {  # name -> value from one runs.csv row, already in display units
    "ready_max_ms": lambda r: ratio(f(r, "alice_ready_ns_max"), 1e6),
    "ready_mean_ms": lambda r: ratio(f(r, "alice_ready_ns_mean"), 1e6),
    "key_max_ms": lambda r: ratio(f(r, "alice_end_ns_max"), 1e6),
    # from the start of this session, mean over pairs. Round 0 starts at T0 (Alice's t_start is
    # taken after her AS exchange, which belongs to setup); later rounds start at t_start.
    "setup_ms": lambda r: ratio(f(r, "alice_ready_ns_mean") - session_start(r), 1e6),
    "session_ms": lambda r: ratio(f(r, "alice_end_ns_mean") - session_start(r), 1e6),
    "as_ms": lambda r: ratio(f(r, "alice_as_wall_ns_mean"), 1e6),
    "handshake_ms": lambda r: ratio(f(r, "alice_handshake_wall_ns_mean"), 1e6),
    "setup_cpu_ms": lambda r: ratio((f(r, "alice_handshake_cpu_ns_mean", "bob_handshake_cpu_ns_mean") or 0)
                                    + (f(r, "alice_as_cpu_ns_mean") or 0), 1e6),
    "cpu_per_msg_us": lambda r: ratio(ratio(f(r, "alice_auth_msg_cpu_ns_mean", "bob_auth_msg_cpu_ns_mean"),
                                            f(r, "alice_auth_msg_calls_mean", "bob_auth_msg_calls_mean")), 1e3),
    "auth_cpu_session_ms": lambda r: ratio(f(r, "alice_auth_msg_cpu_ns_mean", "bob_auth_msg_cpu_ns_mean"), 1e6),
    "messages": lambda r: f(r, "alice_qkd_messages_sent_mean", "alice_qkd_messages_recv_mean"),
    "overhead_per_msg_b": lambda r: ratio(f(r, "alice_auth_overhead_bytes_mean"), f(r, "alice_auth_msg_calls_mean")),
    "overhead_session_b": lambda r: f(r, "alice_auth_overhead_bytes_mean"),
    "hs_bytes": lambda r: f(r, "alice_hs_bytes_sent_mean", "alice_hs_bytes_recv_mean"),
    "net_kib_alice": lambda r: ratio(f(r, "alice_proc_net_rx_bytes_mean", "alice_proc_net_tx_bytes_mean"), 1024),
    "storage_alice_b": lambda r: f(r, "alice_storage_bytes_mean"),
    "storage_bob_b": lambda r: f(r, "bob_storage_bytes_mean"),
    "rss_alice_mib": lambda r: ratio(f(r, "alice_proc_peak_rss_bytes_mean"), 2**20),
    "proc_cpu_alice_ms": lambda r: ratio(f(r, "alice_proc_process_cpu_ns_mean"), 1e6),
    "key_bits": lambda r: f(r, "alice_key_bits_mean"),
    "qber_pct": lambda r: ratio(f(r, "alice_qber_mean"), 0.01),
    "kdc_cpu_ms": lambda r: ratio(f(r, "kdc_cpu_ns"), 1e6),
    "kdc_rss_mib": lambda r: ratio(f(r, "kdc_peak_rss_bytes"), 2**20),
    "kdc_as_req": lambda r: f(r, "kdc_as_req"),
    "kdc_tgs_req": lambda r: f(r, "kdc_tgs_req"),
}


def mean_ci(vals):
    m = statistics.fmean(vals)
    if len(vals) < 2:
        return m, 0.0
    t = T95[len(vals) - 2] if len(vals) - 1 <= len(T95) else 1.96
    return m, t * statistics.stdev(vals) / math.sqrt(len(vals))


def main(batch, out):
    batch = Path(batch)
    runs = list(csv.DictReader(open(batch / "runs.csv")))
    groups, failed = {}, {}
    for r in runs:
        k = (r["variant"], int(r["pairs"]), int(r["round"]))
        good = r["keys_match_all"] == "True" and r["sessions_ok"] == r["sessions"]
        (groups.setdefault(k, []) if good else failed.setdefault(k, [])).append(r)
    rows = []
    for (variant, pairs, rnd), rs in sorted(groups.items(), key=lambda kv: (ORDER.index(kv[0][0]), kv[0][1], kv[0][2])):
        row = {"variant": variant, "mode": LABEL[variant], "pairs": pairs, "round": rnd,
               "repeats": len(rs), "failed": len(failed.get((variant, pairs, rnd), []))}
        for name, get in METRICS.items():
            vals = [v for v in (get(r) for r in rs) if v is not None]
            if vals:
                m, ci = mean_ci(vals)
                row[name], row[name + "_ci"] = round(m, 4), round(ci, 4)
            else:
                row[name], row[name + "_ci"] = None, None
        rows.append(row)
    meta = json.load(open(batch / "batch.json"))
    h = meta["host"]
    info = [
        {"label": "aggregate.py", "value": Path(__file__).read_text(), "type": "code", "lang": "python"},
        {"label": "Input", "value": f"results/{batch.name}/runs.csv ({len(runs)} run-rounds)"},
        {"label": "Machine", "value": f"{h['cpus']} vCPU {h['machine']} VM, {h['docker_mem_bytes'] / 2**30:.1f} GiB, "
                                       f"Docker {h['docker'].split()[0]}, Python {h['python']}"},
        {"label": "Settings", "value": f"{meta['pulses']} pulses, error rate {meta['error_rate']}, loss {meta['loss']}, "
                                        f"EC {meta['ec']}, PA {meta['pa']}, {meta['repeats']} repeats, {meta['rounds']} rounds"},
        {"label": "Started", "value": meta["started"]},
    ]
    Path(out).write_text(json.dumps({"rows": rows, "meta": info}, indent=1))
    print(f"{len(rows)} rows, {sum(len(v) for v in failed.values())} failed run-rounds left out")


if __name__ == "__main__":
    main(*sys.argv[1:])
