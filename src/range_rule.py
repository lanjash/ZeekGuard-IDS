#!/usr/bin/env python3
"""range_rule.py : règle de plage en complément du modèle (n'écrit que dans ses propres fichiers).

Principe : une fenêtre est signalée si n_conns, n_unique_dst, n_unique_ports ou total_orig_bytes
dépasse une borne FIXE propre à l'adresse. Les bornes sont calculées UNE FOIS sur le trafic normal
(hors attaques déclarées), puis figées dans range_bounds.json : elles ne bougent pas en direct.

  python3 range_rule.py --calibrate 3   calcule et écrit /root/range_bounds.json (lecture des historiques)
  python3 range_rule.py                 mode direct (cron chaque minute) : lit les nouvelles lignes de
                                        live_scores_v2.csv et ajoute les alertes à /root/alerts_range.log
Ne modifie ni le détecteur, ni live_scores_v2.csv, ni alerts_live.log.
"""
import argparse, csv, json, os, sys
from datetime import datetime

D = '/root/'
SCORES = D + 'live_scores_v2.csv'
SCENARIOS = D + 'attack_scenarios.csv'
BOUNDS = D + 'range_bounds.json'
STATE = D + 'range_state.json'
OUT = D + 'alerts_range.log'
IPS = ['192.168.1.16', '192.168.1.17', '192.168.1.18']
FE = ['n_conns', 'n_unique_dst', 'n_unique_ports', 'total_orig_bytes']


def log(msg):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}", flush=True)


def calibrate(factor):
    import pandas as pd
    W = pd.Timedelta(minutes=5)
    d = pd.read_csv(SCORES)
    d['ws'] = pd.to_datetime(d.window_start, format='mixed')
    d = d[d.src_ip.isin(IPS)].copy()
    a = pd.read_csv(SCENARIOS)
    a['t0'] = pd.to_datetime(a.attack_start, format='mixed')
    a['t1'] = pd.to_datetime(a.attack_end, format='mixed')
    d['atk'] = False
    for _, r in a.iterrows():
        m = (d.src_ip == r.src_ip) & (d.ws + W > r.t0) & (d.ws <= r.t1 + pd.Timedelta(minutes=1))
        d.loc[m, 'atk'] = True
    n = d[~d.atk]
    out = {'factor': factor, 'calibrated_at': f"{datetime.now():%Y-%m-%d %H:%M:%S}",
           'normal_windows': int(len(n)), 'ref_quantile': 0.995, 'bounds': {}, 'ref': {}}
    for ip in IPS:
        g = n[n.src_ip == ip]
        ref = g[FE].quantile(.995).clip(lower=1)
        out['ref'][ip] = {f: float(ref[f]) for f in FE}
        out['bounds'][ip] = {f: float(ref[f]) * factor for f in FE}
    with open(BOUNDS, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


def load_state():
    try:
        with open(STATE, encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def save_state(st):
    tmp = STATE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(st, f)
    os.replace(tmp, STATE)


def num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return 0.0


def live():
    with open(BOUNDS, encoding='utf-8') as f:
        bounds = json.load(f)['bounds']
    with open(SCORES, encoding='utf-8', errors='replace', newline='') as f:
        header = next(csv.reader([f.readline()]))
    size = os.path.getsize(SCORES)
    st = load_state()
    if st is None:
        save_state({'offset': size})
        log(f"Initialisation : position {size}, historique ignoré.")
        return
    if size < st['offset']:
        st['offset'] = 0
    with open(SCORES, 'rb') as f:
        f.seek(st['offset'])
        data = f.read()
    end = data.rfind(b'\n')
    if end < 0:
        return
    chunk = data[: end + 1]
    st['offset'] += len(chunk)
    lines = [l for l in chunk.decode('utf-8', 'replace').splitlines() if l.strip()]
    if st['offset'] == len(chunk) and lines and lines[0].startswith('window_start'):
        lines = lines[1:]                      # offset 0 : on saute l'en-tête
    alerts = []
    for row in csv.reader(lines):
        if len(row) != len(header):
            continue
        r = dict(zip(header, row))
        ip = r.get('src_ip')
        if ip not in bounds:
            continue
        over = [f"{f}={r[f]} (borne {bounds[ip][f]:g})" for f in FE if num(r.get(f)) > bounds[ip][f]]
        if over:
            at = r.get('scored_at') or f"{datetime.now():%Y-%m-%d %H:%M:%S}"
            alerts.append(f"{at} ALERTE-PLAGE {r.get('device', '?')} ({ip}) fenêtre {r['window_start']} "
                          f"(+5 min) {', '.join(over)}")
    if alerts:
        with open(OUT, 'a', encoding='utf-8') as f:
            f.write('\n'.join(alerts) + '\n')
        log(f"{len(alerts)} alerte(s) de plage ajoutée(s) à {OUT}")
    save_state(st)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--calibrate', type=float)
    args = ap.parse_args()
    try:
        calibrate(args.calibrate) if args.calibrate else live()
    except Exception as e:
        log(f"ERREUR : {e}")
        sys.exit(1)
