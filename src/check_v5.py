#!/usr/bin/env python3
"""check_v5.py : contrôle des scores du détecteur parallèle v5, équipement par équipement (LECTURE SEULE).

Ne garde que les fenêtres notées APRÈS l'installation des modèles v5 (date du fichier le plus récent de
/root/models_v5, ou --since "AAAA-MM-JJ HH:MM:SS"), pour ne pas mélanger ancien et nouveau modèle.

Par équipement : nombre de fenêtres, part sous le seuil (depuis l'échange et sur les 3 dernières heures),
score médian, 5e centile, minimum. Une part sous le seuil élevée sur du trafic normal = modèle mal calé.

  python3 check_v5.py [--since "2026-11-14 15:00:00"] [--hours 3]
"""
import argparse, glob, os
from datetime import datetime, timedelta
import pandas as pd

SCORES = '/root/live_scores_v5.csv'
MODELS = '/root/models_v5'

ap = argparse.ArgumentParser()
ap.add_argument('--since')
ap.add_argument('--hours', type=float, default=3)
ap.add_argument('--scores', default=SCORES)
ap.add_argument('--models', default=MODELS)
a = ap.parse_args()

if a.since:
    since = datetime.strptime(a.since, '%Y-%m-%d %H:%M:%S')
else:
    files = [p for p in glob.glob(os.path.join(a.models, '*')) if os.path.isfile(p)]
    if not files:
        raise SystemExit(f"Aucun fichier dans {a.models} : donne --since")
    since = datetime.fromtimestamp(max(os.path.getmtime(p) for p in files))

d = pd.read_csv(a.scores)
need = {'src_ip', 'score', 'below', 'scored_at'}
if not need <= set(d.columns):
    raise SystemExit(f"Colonnes manquantes {need - set(d.columns)} ; colonnes présentes : {list(d.columns)}")
d['sa'] = pd.to_datetime(d.scored_at, format='mixed', errors='coerce')
d['below'] = pd.to_numeric(d['below'], errors='coerce').fillna(0)
d = d[d.sa >= since]
tcol = 'device' if 'device' in d.columns else 'src_ip'
recent = d.sa >= (d.sa.max() - timedelta(hours=a.hours)) if len(d) else d.sa >= since

print(f"Modèles v5 installés : {since}   |   fenêtres notées depuis : {len(d)}   |   dernière : {d.sa.max()}\n")
print(f"{'type':<10} {'adresse':<14} {'fen.':>6} {'%sous seuil':>12} {f'%sous ({a.hours:g} h)':>14} {'médiane':>9} {'p5':>8} {'min':>8}")
rows = []
for (t, ip), g in d.groupby([tcol, 'src_ip']):
    r = g[recent.loc[g.index]]
    rows.append((t, ip, len(g), 100 * g.below.mean(), 100 * r.below.mean() if len(r) else float('nan'),
                 g.score.median(), g.score.quantile(.05), g.score.min()))
for t, ip, n, pb, pr, med, p5, mn in sorted(rows, key=lambda x: (str(x[0]), x[1])):
    flag = '  <-- ATTENTION (>90 %)' if pb > 90 else '  <-- à regarder (>10 %)' if pb > 10 else ''
    print(f"{str(t):<10} {ip:<14} {n:>6} {pb:>11.1f}% {pr:>13.1f}% {med:>9.4f} {p5:>8.4f} {mn:>8.4f}{flag}")
print("\nRepère : les 3 SMD d'origine produisaient environ 10 fausses alertes par jour (moins de 1 % des fenêtres).")
