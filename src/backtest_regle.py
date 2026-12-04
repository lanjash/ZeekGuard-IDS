#!/usr/bin/env python3
"""backtest_regle.py : teste, sur l'historique, une règle de plage face au modèle (LECTURE SEULE).

Règle : pour chaque adresse, borne = FACTEUR x p99.5 des valeurs NORMALES (hors attaques
déclarées) de n_conns, n_unique_dst, n_unique_ports, total_orig_bytes. Une fenêtre est
signalée si au moins un indicateur dépasse sa borne.

Usage : python3 backtest_regle.py [--factors 3,5,10] [--detail 5]
Ne modifie aucun fichier.
"""
import argparse
import numpy as np
import pandas as pd

D = '/root/'
FE = ['n_conns', 'n_unique_dst', 'n_unique_ports', 'total_orig_bytes']
IPS = ['192.168.1.16', '192.168.1.17', '192.168.1.18']
W = pd.Timedelta(minutes=5)

ap = argparse.ArgumentParser()
ap.add_argument('--factors', default='3,5,10')
ap.add_argument('--detail', type=float, default=5)
args = ap.parse_args()

d = pd.read_csv(D + 'live_scores_v2.csv')
d['ws'] = pd.to_datetime(d.window_start, format='mixed')
d = d[d.src_ip.isin(IPS)].copy()
d['below'] = pd.to_numeric(d['below'], errors='coerce').fillna(0).astype(int)

a = pd.read_csv(D + 'attack_scenarios.csv')
a['t0'] = pd.to_datetime(a.attack_start, format='mixed')
a['t1'] = pd.to_datetime(a.attack_end, format='mixed')
a = a[a.src_ip.isin(IPS)].reset_index(drop=True)

# une fenêtre appartient à une attaque si [ws, ws+5min) rencontre [t0, t1 + 1 min]
d['atk'] = -1
for i, r in a.iterrows():
    m = (d.src_ip == r.src_ip) & (d.ws + W > r.t0) & (d.ws <= r.t1 + pd.Timedelta(minutes=1))
    d.loc[m, 'atk'] = i

normal = d[d.atk < 0]
ref = {ip: normal[normal.src_ip == ip][FE].quantile(.995).clip(lower=1) for ip in IPS}


def flag(df, factor):
    out = np.zeros(len(df), dtype=bool)
    for ip in IPS:
        m = (df.src_ip == ip).values
        bounds = ref[ip] * factor
        for f in FE:
            out[m] |= (df[f].values[m] > bounds[f])
    return pd.Series(out, index=df.index)


print('Référence (p99.5 du trafic normal déclaré) :')
print(pd.DataFrame(ref).round(0).to_string())
live = [i for i in a.index if (d.atk == i).any()]
NA = len(live)
print(f'\n{len(a)} attaques déclarées, dont {NA} avec des fenêtres en direct (les {len(a) - NA} autres '
      f'sont antérieures au détecteur en direct et ne peuvent pas être testées ici) ; {len(normal)} fenêtres normales\n')

summary = []
details = {}
for fct in [float(x) for x in args.factors.split(',')]:
    d['rule'] = flag(d, fct)
    first_rule = first_model = any_rule = any_model = 0
    miss = []
    for i, r in a.iterrows():
        g = d[d.atk == i].sort_values('ws')
        if g.empty:
            continue
        first_rule += int(g.rule.iloc[0])
        first_model += int(g.below.iloc[0])
        any_rule += int(g.rule.any())
        any_model += int(g.below.any())
        if not g.rule.iloc[0]:
            miss.append((r.src_ip, r.scenario_name, str(r.t0), int(g.rule.sum()), len(g)))
    fp = d[(d.atk < 0) & d.rule].sort_values(['src_ip', 'ws'])
    eps = []
    for ip, g in fp.groupby('src_ip'):
        start = prev = None
        for ws in g.ws:
            if start is None or ws - prev > W:
                if start is not None:
                    eps.append((ip, start, prev))
                start = ws
            prev = ws
        if start is not None:
            eps.append((ip, start, prev))
    summary.append((fct, first_rule, any_rule, len(eps), len(fp)))
    details[fct] = (miss, eps)

print('FACTEUR | règle: 1re fenêtre | règle: au moins 1 | épisodes hors attaques (fenêtres)')
for fct, f1, an, ne, nw in summary:
    print(f'x{fct:<6g} | {f1:>3}/{NA}            | {an:>3}/{NA}             | {ne} ({nw})')
d['rule'] = False
print(f'MODÈLE  | {int(sum(d[d.atk == i].sort_values("ws").below.iloc[0] for i in a.index if (d.atk == i).any())):>3}/{NA} (1re fenêtre sous le seuil) | '
      f'{sum(bool(d[d.atk == i].below.any()) for i in a.index)}/{NA} (au moins 1)')

miss, eps = details[args.detail]
print(f'\n=== Facteur x{args.detail:g} : attaques dont la 1re fenêtre N\'EST PAS signalée par la règle')
for m in miss:
    print(f'{m[0]} {m[1]:<18} {m[2]}  fenêtres signalées {m[3]}/{m[4]}')
if not miss:
    print('aucune')
print(f'\n=== Facteur x{args.detail:g} : épisodes signalés HORS attaques déclarées')
for ip, s, e in eps:
    sub = d[(d.src_ip == ip) & (d.ws >= s) & (d.ws <= e)]
    print(f'{ip}  {s} -> {e}  n_conns max {int(sub.n_conns.max())}, ports max {int(sub.n_unique_ports.max())}')
if not eps:
    print('aucun')
