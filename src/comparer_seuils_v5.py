#!/usr/bin/env python3
"""comparer_seuils_v5.py : ancien et nouveau modèle, chacun avec SON seuil à taux de fausses alertes égal (LECTURE SEULE)."""
import argparse
import joblib
import numpy as np
import pandas as pd

FEATURES, SCEN = "/root/features_v4.csv", "/root/attack_scenarios.csv"
IPS = {16: "camera", 27: "camera", 28: "camera", 29: "camera", 31: "camera", 17: "printer", 24: "printer",
       25: "printer", 26: "printer", 30: "printer", 18: "biometric", 32: "biometric", 33: "biometric",
       34: "biometric", 35: "biometric"}
LABEL = {f"192.168.1.{n}": t for n, t in IPS.items()}
ORIG = {"192.168.1.16", "192.168.1.17", "192.168.1.18"}
FC = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes", "total_resp_bytes", "mean_duration",
      "std_duration", "upload_download_ratio", "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio",
      "mean_interval", "n_novel_dst", "hour_sin", "hour_cos", "is_weekend"]
FE4 = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes"]
EXTRA = [("192.168.1.16", "scan_reseau", t) for t in ("2026-11-13 09:40:00", "2026-11-14 12:30:00",
         "2026-11-14 14:50:00", "2026-11-16 12:05:00", "2026-11-19 06:00:00", "2026-11-19 13:55:00")] + \
        [("192.168.1.17", "exfiltration_5Mo", t) for t in ("2026-11-16 15:15:00", "2026-11-19 11:45:00")]

ap = argparse.ArgumentParser()
ap.add_argument("--old", default="/root/models_v5")
ap.add_argument("--new", required=True)
ap.add_argument("--eval-start", default="2026-11-21 00:00:00")
ap.add_argument("--fp", type=float, default=1.0, help="taux de fenêtres normales sous le seuil, en %%")
a = ap.parse_args()
W = pd.Timedelta(minutes=5)

d = pd.read_csv(FEATURES)
d["window_start"] = pd.to_datetime(d["window_start"], format="mixed")
d = d[d.src_ip.isin(LABEL)].copy()
d["std_duration"] = d["std_duration"].fillna(0)
d = d.dropna(subset=FC)
M = {(k, t): joblib.load(f"{p}/isoforest_{t}.joblib") for k, p in (("old", a.old), ("new", a.new))
     for t in ("camera", "printer", "biometric")}

ev = d[d.window_start >= a.eval_start]
keep = pd.Series(True, index=ev.index)
for ip, g in ev.groupby("src_ip"):
    keep[g.index[(g[FE4] > 3 * g[FE4].quantile(.99).clip(lower=1)).any(axis=1)]] = False
ev = ev[keep]
print(f"Trafic normal d'évaluation : {len(ev)} fenêtres, du {ev.window_start.min()} au {ev.window_start.max()}\n")
print("Seuil par type pour 0,5 % / 1 % / 2 % de fenêtres normales sous le seuil")
print(f"{'type':<10} {'modèle':<7} {'0,5 %':>8} {'1 %':>8} {'2 %':>8}")
thr = {}
for t in ("camera", "printer", "biometric"):
    sub = ev[ev.src_ip.map(LABEL) == t]
    for k in ("old", "new"):
        s = M[(k, t)].decision_function(sub)
        q = [np.quantile(s, x / 100) for x in (0.5, 1, 2)]
        thr[(k, t)] = float(np.quantile(s, a.fp / 100))
        print(f"{t:<10} {k:<7} {q[0]:>8.4f} {q[1]:>8.4f} {q[2]:>8.4f}")
print(f"\nSeuils retenus pour la comparaison ({a.fp:g} % de fausses alertes) : "
      + ", ".join(f"{k} {t} {v:.4f}" for (k, t), v in thr.items()) + "\n")

atk = []
for _, r in pd.read_csv(SCEN).iterrows():
    if r["src_ip"] in ORIG:
        atk.append((r["src_ip"], r["scenario_name"], pd.to_datetime(r["attack_start"]), pd.to_datetime(r["attack_end"])))
for ip, n, t in EXTRA:
    atk.append((ip, n, pd.Timestamp(t), pd.Timestamp(t) + pd.Timedelta(minutes=4)))
rows = []
for ip, n, t0, t1 in atk:
    g = d[(d.src_ip == ip) & (d.window_start + W > t0) & (d.window_start <= t1)]
    if g.empty:
        continue
    t = LABEL[ip]
    so, sn = M[("old", t)].decision_function(g).min(), M[("new", t)].decision_function(g).min()
    rows.append(dict(t=t, n=n, t0=t0, old=so, new=sn, do=so < thr[("old", t)], dn=sn < thr[("new", t)],
                     mo=thr[("old", t)] - so, mn=thr[("new", t)] - sn))
r = pd.DataFrame(rows)
print("Par scénario : attaques / détectées ancien / détectées nouveau / marge médiane (seuil - score) ancien -> nouveau")
for (t, n), g in r.groupby(["t", "n"]):
    print(f"  {t:<10} {n:<28} {len(g):>3} / {int(g.do.sum()):>3} / {int(g.dn.sum()):>3}   {g.mo.median():>8.4f} -> {g.mn.median():>8.4f}")
print(f"\nTotal : ancien {int(r.do.sum())}/{len(r)}  |  nouveau {int(r.dn.sum())}/{len(r)}")
print("Détectées par l'ancien seulement :", int((r.do & ~r.dn).sum()), " | par le nouveau seulement :", int((~r.do & r.dn).sum()))
