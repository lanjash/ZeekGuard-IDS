#!/usr/bin/env python3
"""attaques_glissant_v5.py : détection des attaques sur les fenêtres GLISSANTES, à taux de fausses alertes égal (LECTURE SEULE)."""
import argparse
import joblib
import numpy as np
import pandas as pd

LIVE5, LIVE2, SCEN = "/root/live_scores_v5.csv", "/root/live_scores_v2.csv", "/root/attack_scenarios.csv"
ORIG = {"192.168.1.16": "camera", "192.168.1.17": "printer", "192.168.1.18": "biometric"}
FC = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes", "total_resp_bytes", "mean_duration",
      "std_duration", "upload_download_ratio", "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio",
      "mean_interval", "n_novel_dst", "hour_sin", "hour_cos", "is_weekend"]
FE4 = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes"]
FPS = (0.1, 0.3, 1.0)

ap = argparse.ArgumentParser()
ap.add_argument("--new", required=True)
ap.add_argument("--old", default="/root/models_v5")
ap.add_argument("--calib-start", default="2026-11-21 00:00:00")
ap.add_argument("--calib-end", default="2026-11-26 11:50:00")
a = ap.parse_args()


def load(path, need):
    d = pd.read_csv(path)
    miss = [c for c in need if c not in d.columns]
    if miss:
        raise SystemExit(f"{path} : colonnes absentes {miss}\nColonnes présentes : {list(d.columns)}")
    d["window_start"] = pd.to_datetime(d["window_start"], format="mixed")
    d = d[d.src_ip.isin(ORIG)].copy()
    d["std_duration"] = d["std_duration"].fillna(0)
    return d.dropna(subset=FC)


M = {(k, t): joblib.load(f"{p}/isoforest_{t}.joblib") for k, p in (("old", a.old), ("new", a.new)) for t in ORIG.values()}


def score(d):
    d = d.copy()
    for k in ("old", "new"):
        d[k] = np.nan
        for ip, t in ORIG.items():
            m = d.src_ip == ip
            if m.any():
                d.loc[m, k] = M[(k, t)].decision_function(d[m])
    return d


c = load(LIVE5, FC + ["window_start", "src_ip", "scored_at"])
c["sa"] = pd.to_datetime(c["scored_at"], format="mixed", errors="coerce")
c = c[(c.sa >= a.calib_start) & (c.sa <= a.calib_end)]
for ip, g in c.groupby("src_ip"):
    c = c.drop(g.index[(g[FE4] > 3 * g[FE4].quantile(.99).clip(lower=1)).any(axis=1)])
c = score(c)
thr = {(k, ip, fp): float(np.quantile(c.loc[c.src_ip == ip, k], fp / 100)) for k in ("old", "new") for ip in ORIG for fp in FPS}
print(f"Calibrage : {len(c)} fenêtres normales du temps réel ({a.calib_start} -> {a.calib_end})\n")

v2 = load(LIVE2, FC + ["window_start", "src_ip"])
sc = pd.read_csv(SCEN)
W = pd.Timedelta(minutes=5)
rows = []
for _, r in sc.iterrows():
    if r["src_ip"] not in ORIG:
        continue
    t0, t1 = pd.to_datetime(r["attack_start"]), pd.to_datetime(r["attack_end"])
    g = v2[(v2.src_ip == r["src_ip"]) & (v2.window_start + W > t0) & (v2.window_start <= t1)]
    if len(g):
        g = score(g)
        rows.append(dict(scen=r["scenario_name"], ip=r["src_ip"], old=g.old.min(), new=g.new.min(), n=len(g)))
r = pd.DataFrame(rows)
print(f"{len(r)} attaques retrouvées dans {LIVE2} (fenêtres glissantes)\n")
print("Attaques détectées (au moins une fenêtre sous le seuil de l'équipement) : ancien / nouveau, selon le taux de fausses alertes")
print(f"{'scénario':<28} {'att.':>4} | " + " | ".join(f"{fp:g} % anc/nouv".rjust(15) for fp in FPS))
for s, g in r.groupby("scen"):
    cells = []
    for fp in FPS:
        do = sum(x.old < thr[("old", x.ip, fp)] for x in g.itertuples())
        dn = sum(x.new < thr[("new", x.ip, fp)] for x in g.itertuples())
        cells.append(f"{do:>3} / {dn:<3}".rjust(15))
    print(f"{s:<28} {len(g):>4} | " + " | ".join(cells))
