#!/usr/bin/env python3
"""comparer_attaques_v5.py : l'ancien et le nouveau modèle détectent-ils toujours les attaques ? (LECTURE SEULE)"""
import argparse
import joblib
import pandas as pd

FEATURES, SCEN = "/root/features_v4.csv", "/root/attack_scenarios.csv"
LABEL = {"192.168.1.16": "camera", "192.168.1.17": "printer", "192.168.1.18": "biometric"}
THR = {"camera": -0.05, "printer": -0.05, "biometric": -0.15}
FEATURE_COLUMNS = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes", "total_resp_bytes",
                   "mean_duration", "std_duration", "upload_download_ratio", "proto_tcp_ratio", "proto_udp_ratio",
                   "proto_icmp_ratio", "mean_interval", "n_novel_dst", "hour_sin", "hour_cos", "is_weekend"]
EXTRA = [("192.168.1.16", "scan_reseau", t) for t in
         ("2026-11-13 09:40:00", "2026-11-14 12:30:00", "2026-11-14 14:50:00", "2026-11-16 12:05:00",
          "2026-11-19 06:00:00", "2026-11-19 13:55:00")] + \
        [("192.168.1.17", "exfiltration_5Mo", t) for t in ("2026-11-16 15:15:00", "2026-11-19 11:45:00")]

ap = argparse.ArgumentParser()
ap.add_argument("--old", default="/root/models_v5")
ap.add_argument("--new", required=True)
a = ap.parse_args()
W = pd.Timedelta(minutes=5)

d = pd.read_csv(FEATURES)
d["window_start"] = pd.to_datetime(d["window_start"], format="mixed")
d = d[d.src_ip.isin(LABEL)].copy()
d["std_duration"] = d["std_duration"].fillna(0)
d = d.dropna(subset=FEATURE_COLUMNS)

atk = []
sc = pd.read_csv(SCEN)
for _, r in sc.iterrows():
    if r["src_ip"] in LABEL:
        atk.append((r["src_ip"], r["scenario_name"], pd.to_datetime(r["attack_start"]), pd.to_datetime(r["attack_end"]), "déclarée"))
for ip, name, t in EXTRA:
    t = pd.Timestamp(t)
    atk.append((ip, name, t, t + pd.Timedelta(minutes=4), "non déclarée"))

rows = []
for ip, name, t0, t1, src in atk:
    g = d[(d.src_ip == ip) & (d.window_start + W > t0) & (d.window_start <= t1)]
    if g.empty:
        continue
    typ = LABEL[ip]
    so = joblib.load(f"{a.old}/isoforest_{typ}.joblib").decision_function(g)
    sn = joblib.load(f"{a.new}/isoforest_{typ}.joblib").decision_function(g)
    rows.append(dict(typ=typ, scen=name, src=src, t0=t0, old=float(so.min()), new=float(sn.min()), thr=THR[typ]))
r = pd.DataFrame(rows)
r["det_old"] = r.old < r.thr
r["det_new"] = r.new < r.thr
print(f"{len(r)} attaques ayant des fenêtres dans features_v4.csv (sur {len(atk)} listées)\n")
print("Par scénario : attaques / détectées (ancien) / détectées (nouveau) / score minimal médian ancien -> nouveau (seuil)")
for (typ, scen), g in r.groupby(["typ", "scen"]):
    print(f"  {typ:<10} {scen:<28} {len(g):>3} / {int(g.det_old.sum()):>3} / {int(g.det_new.sum()):>3}   "
          f"{g.old.median():>8.4f} -> {g.new.median():>8.4f}   ({g.thr.iloc[0]})")
print(f"\nTotal : ancien {int(r.det_old.sum())}/{len(r)}  |  nouveau {int(r.det_new.sum())}/{len(r)}")
reg = r[r.det_old & ~r.det_new]
print("\nAttaques détectées par l'ancien modèle et PAS par le nouveau :", "aucune" if reg.empty else "")
for _, x in reg.iterrows():
    print(f"  {x.typ:<10} {x.scen:<24} {x.t0}  ancien {x.old:.4f}  nouveau {x.new:.4f}  (seuil {x.thr})")
gain = r[~r.det_old & r.det_new]
print("Attaques détectées par le nouveau et PAS par l'ancien :", "aucune" if gain.empty else len(gain))
