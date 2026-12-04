#!/usr/bin/env python3
"""comparer_modeles_v5.py : compare deux jeux de modèles v5 sur une période JAMAIS vue à l'entraînement (LECTURE SEULE).

Pour chaque équipement : part de fenêtres sous le seuil, score médian et 5e centile, avec l'ancien et le nouveau modèle.
Les fenêtres de volume anormal (attaques, balayages) sont écartées : on ne mesure que le trafic normal.
Affiche aussi, par type, le score en dessous duquel passe 1 % des fenêtres (aide au réglage du seuil).

  python3 comparer_modeles_v5.py --new /root/models_v5_new --eval-start "2026-11-21 00:00:00"
"""
import argparse
import joblib
import pandas as pd

FEATURES = "/root/features_v4.csv"
DEVICE = {16: "camera", 27: "camera", 28: "camera", 29: "camera", 31: "camera",
          17: "printer", 24: "printer", 25: "printer", 26: "printer", 30: "printer",
          18: "biometric", 32: "biometric", 33: "biometric", 34: "biometric", 35: "biometric"}
LABEL = {f"192.168.1.{n}": t for n, t in DEVICE.items()}
THR = {"camera": -0.05, "printer": -0.05, "biometric": -0.15}
FEATURE_COLUMNS = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes", "total_resp_bytes",
                   "mean_duration", "std_duration", "upload_download_ratio", "proto_tcp_ratio", "proto_udp_ratio",
                   "proto_icmp_ratio", "mean_interval", "n_novel_dst", "hour_sin", "hour_cos", "is_weekend"]
FE4 = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes"]

ap = argparse.ArgumentParser()
ap.add_argument("--old", default="/root/models_v5")
ap.add_argument("--new", required=True)
ap.add_argument("--eval-start", required=True)
ap.add_argument("--eval-end", default=None)
a = ap.parse_args()

d = pd.read_csv(FEATURES)
d["window_start"] = pd.to_datetime(d["window_start"], format="mixed")
d = d[d.src_ip.isin(LABEL)].copy()
d["std_duration"] = d["std_duration"].fillna(0)
d = d.dropna(subset=FEATURE_COLUMNS)

ev = d[d.window_start >= a.eval_start]
if a.eval_end:
    ev = ev[ev.window_start <= a.eval_end]
keep = pd.Series(True, index=ev.index)
for ip, g in ev.groupby("src_ip"):                     # écarter les fenêtres de volume anormal
    ref = g[FE4].quantile(.99).clip(lower=1)
    keep[g.index[(g[FE4] > 3 * ref).any(axis=1)]] = False
print(f"Période d'évaluation : {ev.window_start.min()} -> {ev.window_start.max()} | "
      f"{len(ev)} fenêtres, dont {int((~keep).sum())} de volume anormal écartées\n")
ev = ev[keep]

res, q01 = [], {}
for typ in ("camera", "printer", "biometric"):
    sub = ev[ev.src_ip.map(LABEL) == typ]
    if sub.empty:
        continue
    so = joblib.load(f"{a.old}/isoforest_{typ}.joblib").decision_function(sub)
    sn = joblib.load(f"{a.new}/isoforest_{typ}.joblib").decision_function(sub)
    s2 = sub.assign(old=so, new=sn)
    q01[typ] = (pd.Series(so).quantile(.01), pd.Series(sn).quantile(.01))
    for ip, g in s2.groupby("src_ip"):
        res.append((typ, ip, len(g), 100 * (g.old < THR[typ]).mean(), 100 * (g.new < THR[typ]).mean(),
                    g.old.median(), g.new.median(), g.old.quantile(.05), g.new.quantile(.05)))

print(f"{'type':<10} {'adresse':<14} {'fen.':>5} | {'%sous ancien':>12} {'%sous nouveau':>13} | {'méd. anc.':>9} {'méd. nouv.':>10} | {'p5 anc.':>8} {'p5 nouv.':>8}")
for r in sorted(res):
    print(f"{r[0]:<10} {r[1]:<14} {r[2]:>5} | {r[3]:>11.1f}% {r[4]:>12.1f}% | {r[5]:>9.4f} {r[6]:>10.4f} | {r[7]:>8.4f} {r[8]:>8.4f}")
print("\nScore sous lequel passe 1 % des fenêtres normales du type (ancien -> nouveau) :")
for typ, (o, n) in q01.items():
    print(f"  {typ:<10} {o:>8.4f} -> {n:>8.4f}   (seuil actuel {THR[typ]})")
