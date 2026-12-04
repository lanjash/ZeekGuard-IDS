#!/usr/bin/env python3
"""rescorer_direct_v5.py : taux RÉEL de fausses alertes sur les fenêtres glissantes du temps réel (LECTURE SEULE)."""
import argparse
import joblib
import numpy as np
import pandas as pd

SCORES = "/root/live_scores_v5.csv"
IPS = {16: "camera", 27: "camera", 28: "camera", 29: "camera", 31: "camera", 17: "printer", 24: "printer",
       25: "printer", 26: "printer", 30: "printer", 18: "biometric", 32: "biometric", 33: "biometric",
       34: "biometric", 35: "biometric"}
LABEL = {f"192.168.1.{n}": t for n, t in IPS.items()}
OLD_THR = {"camera": -0.05, "printer": -0.05, "biometric": -0.15}
FC = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes", "total_resp_bytes", "mean_duration",
      "std_duration", "upload_download_ratio", "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio",
      "mean_interval", "n_novel_dst", "hour_sin", "hour_cos", "is_weekend"]
FE4 = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes"]

ap = argparse.ArgumentParser()
ap.add_argument("--eval-start", default="2026-11-21 00:00:00")
ap.add_argument("--eval-end", default=None)
ap.add_argument("--new", required=True)
ap.add_argument("--calib-end", default="2026-11-24 23:59:59")
ap.add_argument("--fp", type=float, default=1.0, help="%% de fenêtres sous le seuil visé sur la période de calibrage")
a = ap.parse_args()

d = pd.read_csv(SCORES)
miss = [c for c in FC + ["window_start", "src_ip", "score", "scored_at"] if c not in d.columns]
if miss:
    raise SystemExit(f"Colonnes absentes : {miss}\nColonnes présentes : {list(d.columns)}")
d["window_start"] = pd.to_datetime(d["window_start"], format="mixed")
d["sa"] = pd.to_datetime(d["scored_at"], format="mixed", errors="coerce")
d = d[d.src_ip.isin(LABEL) & (d.sa >= a.eval_start)]
if a.eval_end:
    d = d[d.sa <= a.eval_end]
d["std_duration"] = d["std_duration"].fillna(0)
d = d.dropna(subset=FC).copy()
keep = pd.Series(True, index=d.index)
for ip, g in d.groupby("src_ip"):
    keep[g.index[(g[FE4] > 3 * g[FE4].quantile(.99).clip(lower=1)).any(axis=1)]] = False
d = d[keep].copy()
d["type"] = d.src_ip.map(LABEL)
d["new"] = float("nan")
for t in ("camera", "printer", "biometric"):
    m = d.type == t
    d.loc[m, "new"] = joblib.load(f"{a.new}/isoforest_{t}.joblib").decision_function(d[m])

cal, te = d[d.sa <= a.calib_end], d[d.sa > a.calib_end].copy()
days = (te.sa.max() - te.sa.min()).total_seconds() / 86400
print(f"Calibrage : {len(cal)} fenêtres jusqu'au {a.calib_end} | Mesure : {len(te)} fenêtres, {days:.1f} jours | cible {a.fp:g} %\n")
p = a.fp / 100
q_type = lambda col: {t: float(np.quantile(cal.loc[cal.type == t, col], p)) for t in OLD_THR}
q_dev = lambda col: {ip: float(np.quantile(cal.loc[cal.src_ip == ip, col], p)) for ip in LABEL}
to, tn, do, dn = q_type("score"), q_type("new"), q_dev("score"), q_dev("new")
print("Seuils par type :  ancien " + ", ".join(f"{t} {v:.4f}" for t, v in to.items()) + "\n                   nouveau " + ", ".join(f"{t} {v:.4f}" for t, v in tn.items()) + "\n")
te["f0"] = te.score < te.type.map(OLD_THR)
te["f1"] = te.score < te.type.map(to)
te["f2"] = te.score < te.src_ip.map(do)
te["f3"] = te.new < te.type.map(tn)
te["f4"] = te.new < te.src_ip.map(dn)


def episodes(ws):
    n, prev = 0, None
    for t in sorted(ws):
        if prev is None or (t - prev).total_seconds() > 300:
            n += 1
        prev = t
    return n


V = ["f0", "f1", "f2", "f3", "f4"]
print("Épisodes d'alerte PAR JOUR")
print(f"{'adresse':<14} {'type':<10} | {'anc. seuil réel':>15} {'anc. /type':>11} {'anc. /équip.':>13} | {'nouv. /type':>12} {'nouv. /équip.':>14}")
tot = dict.fromkeys(V, 0.0)
for ip, g in sorted(te.groupby("src_ip")):
    e = {v: episodes(g[g[v]].window_start) / days for v in V}
    for v in V:
        tot[v] += e[v]
    print(f"{ip:<14} {LABEL[ip]:<10} | {e['f0']:>15.1f} {e['f1']:>11.1f} {e['f2']:>13.1f} | {e['f3']:>12.1f} {e['f4']:>14.1f}")
print(f"{'TOTAL':<25} | {tot['f0']:>15.1f} {tot['f1']:>11.1f} {tot['f2']:>13.1f} | {tot['f3']:>12.1f} {tot['f4']:>14.1f}")
