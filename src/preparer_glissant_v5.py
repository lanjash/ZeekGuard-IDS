#!/usr/bin/env python3
"""preparer_glissant_v5.py : jeu d'entraînement sur les fenêtres GLISSANTES du temps réel."""
import argparse
import pandas as pd

LIVE, REF, OUT = "/root/live_scores_v5.csv", "/root/features_training_v5.csv", "/root/features_training_v5_glissant.csv"
IPS = [f"192.168.1.{n}" for n in (16, 17, 18, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35)]
TYPE = {**{f"192.168.1.{n}": "camera" for n in (16, 27, 28, 29, 31)}, **{f"192.168.1.{n}": "printer" for n in (17, 24, 25, 26, 30)},
        **{f"192.168.1.{n}": "biometric" for n in (18, 32, 33, 34, 35)}}
FE4 = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes"]

ap = argparse.ArgumentParser()
ap.add_argument("--live-start", default="2026-11-14 12:20:00")
ap.add_argument("--live-end", default="2026-11-21 00:00:00", help="fin (exclue) : la suite sert à l'évaluation")
ap.add_argument("--ref-end", default="2026-10-01 11:30:00")
ap.add_argument("--every", type=int, default=2, help="garde une fenêtre glissante sur N par équipement")
a = ap.parse_args()

ref = pd.read_csv(REF)
cols = list(ref.columns)
ref["window_start"] = pd.to_datetime(ref["window_start"], format="mixed")
ref = ref[ref.window_start <= a.ref_end]

live = pd.read_csv(LIVE)
miss = [c for c in cols if c not in live.columns]
if miss:
    raise SystemExit(f"Colonnes absentes de live_scores_v5.csv : {miss}")
live["window_start"] = pd.to_datetime(live["window_start"], format="mixed")
live = live[live.src_ip.isin(IPS) & (live.window_start >= a.live_start) & (live.window_start < a.live_end)].copy()
n0 = len(live)

drop = pd.Series(False, index=live.index)
for ip, g in live.groupby("src_ip"):
    bad = g[(g[FE4] > 3 * g[FE4].quantile(.99).clip(lower=1)).any(axis=1)].window_start
    for t in bad:
        drop[g.index[(g.window_start >= t - pd.Timedelta(minutes=6)) & (g.window_start <= t + pd.Timedelta(minutes=6))]] = True
live = live[~drop]
print(f"Fenêtres glissantes : {n0} -> {len(live)} après retrait de {int(drop.sum())} fenêtres d'attaque et voisines")
live = live.sort_values(["src_ip", "window_start"])
live = live[live.groupby("src_ip").cumcount() % a.every == 0]

out = (pd.concat([ref[cols], live[cols]]).drop_duplicates(subset=["window_start", "src_ip"])
         .sort_values(["window_start", "src_ip"]))
out.to_csv(OUT, index=False)
print(f"OK  {OUT} écrit : {len(out)} lignes (références phase 1 : {len(ref)}, temps réel : {len(live)})")
out["type"] = out.src_ip.map(TYPE)
print("Lignes par type :", out.groupby("type").size().to_dict())
print("Part de chaque adresse (%) :")
print(out.groupby(["type", "src_ip"]).size().div(out.groupby("type").size(), level="type").mul(100).round(1).to_string())
