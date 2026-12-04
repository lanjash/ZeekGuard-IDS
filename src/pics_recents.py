#!/usr/bin/env python3
"""pics_recents.py : repère dans les données récentes les périodes à EXCLURE de l'entraînement (LECTURE SEULE).

1. Épisodes de volume anormal (balayage, exfiltration, etc.) : une fenêtre est signalée si un indicateur
   (connexions, destinations, ports, octets envoyés) dépasse 3 fois le 99e centile de l'équipement lui-même.
2. Trous de capture : fenêtres où presque aucun équipement n'apparaît (redémarrage, panne de Zeek).
Affiche pour chaque période l'option --gap à passer à prepare_v5.py. Ne modifie aucun fichier.

  python3 pics_recents.py [--start "2026-11-13 09:00:00"] --end "2026-11-21 00:00:00" [--ecrire]

Avec --ecrire (et --end), écrit en plus le fichier /root/prepare_v5_commande.sh : la commande prepare_v5.py
complète, avec ses --gap, à relire (cat) puis à lancer. C'est le seul fichier écrit.
"""
import argparse
import pandas as pd

FEATURES = "/root/features_v4.csv"
IPS = [f"192.168.1.{n}" for n in (16, 17, 18, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35)]
FE = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes"]

ap = argparse.ArgumentParser()
ap.add_argument("--start", default="2026-11-13 09:00:00")
ap.add_argument("--end", default=None)
ap.add_argument("--ecrire", action="store_true")
a = ap.parse_args()

d = pd.read_csv(FEATURES)
d["window_start"] = pd.to_datetime(d["window_start"], format="mixed")
d = d[d.src_ip.isin(IPS) & (d.window_start >= a.start)]
if a.end:
    d = d[d.window_start <= a.end]
print(f"Données lues : {len(d)} fenêtres, du {d.window_start.min()} au {d.window_start.max()}\n")

fmt = lambda t: t.strftime("%Y-%m-%d %H:%M:%S")
gaps = []


def episodes(times, step_min=10):
    out, start, prev = [], None, None
    for t in sorted(times):
        if start is None or (t - prev).total_seconds() > step_min * 60:
            if start is not None:
                out.append((start, prev))
            start = t
        prev = t
    if start is not None:
        out.append((start, prev))
    return out


print("=== 1. Épisodes de volume anormal")
n_ep = 0
for ip in IPS:
    g = d[d.src_ip == ip]
    if g.empty:
        continue
    ref = g[FE].quantile(.99).clip(lower=1)
    bad = g[(g[FE] > 3 * ref).any(axis=1)]
    for s, e in episodes(bad.window_start):
        sub = bad[(bad.window_start >= s) & (bad.window_start <= e)]
        n_ep += 1
        gaps.append((s - pd.Timedelta(minutes=5), e + pd.Timedelta(minutes=5)))
        print(f"{ip:<14} {fmt(s)} -> {fmt(e)}  {len(sub):>2} fen.  conns max {int(sub.n_conns.max()):>6}  "
              f"ports max {int(sub.n_unique_ports.max()):>5}  octets max {int(sub.total_orig_bytes.max()):>9}")
if n_ep == 0:
    print("aucun")

print("\n=== 2. Trous de capture (moins de 6 équipements présents dans la fenêtre)")
cnt = d.groupby("window_start").src_ip.nunique()
holes = cnt[cnt < 6]
n_h = 0
for s, e in episodes(holes.index):
    n_h += 1
    gaps.append((s - pd.Timedelta(minutes=5), e + pd.Timedelta(minutes=5)))
    print(f"{fmt(s)} -> {fmt(e)}  ({int(cnt[s:e].min())} équipement(s) au minimum)")
if n_h == 0:
    print("aucun")

print("\n=== Options à passer à prepare_v5.py (une par période, à relire avant usage)")
for s, e in gaps:
    print(f'--gap "{fmt(s)},{fmt(e)}" \\')
print(f"\n{n_ep} épisode(s) de volume, {n_h} trou(s) de capture.")
if a.ecrire:
    if not a.end:
        raise SystemExit("--ecrire demande --end (fin des données d'entraînement)")
    cmd = f'cd /root && python3 prepare_v5.py --hist-every 3 --end "{a.end}"'
    for s_, e_ in gaps:
        cmd += f' \\\n  --gap "{fmt(s_)},{fmt(e_)}"'
    with open("/root/prepare_v5_commande.sh", "w", encoding="utf-8") as f:
        f.write("#!/bin/bash\n" + cmd + "\n")
    print("Commande écrite dans /root/prepare_v5_commande.sh (à relire avec cat avant de la lancer).")
