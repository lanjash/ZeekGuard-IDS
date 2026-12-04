#!/usr/bin/env python3
"""fast_rule.py : détection rapide des attaques VOLUMÉTRIQUES (balayage, exfiltration, etc.).

Lit le conn.log COURANT de Zeek en continu (lecture seule) et applique les bornes FIGÉES de
range_bounds.json sur une fenêtre glissante de 60 s (au lieu de 5 min notés avec 90 s de grâce).
Comme une fenêtre de 60 s contient au plus les connexions de la fenêtre de 5 min qui la contient,
dépasser une borne calibrée sur 5 min en 60 s est encore plus anormal : pas de fausse alerte en plus.

Mêmes filtres que feature_engineering.filter_scope : adresse source dans la liste des bornes et
orig_pkts > 0. Aucune écriture hors de son journal (alerts_fast.log). NE crée PAS de ticket.

Modes :
  python3 fast_rule.py                 boucle permanente (cron : flock -n pour la relancer si elle s'arrête)
  python3 fast_rule.py --check "AAAA-MM-JJ HH:MM:SS"
                                       compare mes 4 indicateurs sur la fenêtre de 5 min commençant à
                                       cette heure (dans le conn.log courant) avec live_scores_v2.csv
"""
import argparse, csv, json, os, sys, time
from collections import deque
from datetime import datetime

CONN = '/opt/zeek/logs/current/conn.log'
BOUNDS = '/root/range_bounds.json'
OUT = '/root/alerts_fast.log'
SCORES = '/root/live_scores_v2.csv'
WINDOW = 60          # secondes
COOLDOWN = 300       # secondes : une alerte par épisode et par adresse
FE = ['n_conns', 'n_unique_dst', 'n_unique_ports', 'total_orig_bytes']


def log(msg):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}", flush=True)


def fnum(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return 0.0


class ConnReader:
    """Suit conn.log (TSV Zeek) ligne à ligne, gère la rotation horaire."""

    def __init__(self, path, from_start=False):
        self.path = path
        self.fh = None
        self.cols = None
        self.from_start = from_start
        self.buf = ''

    def _open(self, at_end):
        self.fh = open(self.path, 'r', encoding='utf-8', errors='replace')
        self.cols = None
        self.buf = ''
        header = []
        while True:
            pos = self.fh.tell()
            line = self.fh.readline()
            if not line:
                break
            if line.startswith('#'):
                header.append(line)
                if line.startswith('#fields'):
                    self.cols = line.rstrip('\n').split('\t')[1:]
                continue
            self.fh.seek(pos)
            break
        if at_end:
            self.fh.seek(0, os.SEEK_END)

    def read_new(self):
        rows = []
        if self.fh is None:
            if not os.path.exists(self.path):
                return rows
            self._open(at_end=not self.from_start)
            self.from_start = True            # après une rotation, on lit le nouveau fichier en entier
        while True:
            chunk = self.fh.read()
            if not chunk:
                break
            self.buf += chunk
            *lines, self.buf = self.buf.split('\n')
            for line in lines:
                if line.startswith('#fields'):
                    self.cols = line.split('\t')[1:]
                    continue
                if not line or line.startswith('#') or not self.cols:
                    continue
                parts = line.split('\t')
                if len(parts) == len(self.cols):
                    rows.append(dict(zip(self.cols, parts)))
        # rotation : le chemin pointe vers un autre fichier que celui qu'on a ouvert
        try:
            if os.stat(self.path).st_ino != os.fstat(self.fh.fileno()).st_ino:
                self.fh.close()
                self.fh = None
        except FileNotFoundError:
            pass
        return rows


def keep(row, ips):
    """Mêmes filtres que filter_scope : source du périmètre, orig_pkts > 0."""
    return row.get('id.orig_h') in ips and fnum(row.get('orig_pkts')) > 0


def features(entries):
    return {
        'n_conns': len(entries),
        'n_unique_dst': len({e[1] for e in entries}),
        'n_unique_ports': len({e[2] for e in entries}),
        'total_orig_bytes': sum(e[3] for e in entries),
    }


def loop(args):
    with open(args.bounds, encoding='utf-8') as f:
        bj = json.load(f)
    bounds = bj['bounds']
    ips = set(bounds)
    labels = {'192.168.1.16': 'camera', '192.168.1.17': 'printer', '192.168.1.18': 'biometric'}
    win = {ip: deque() for ip in ips}
    last_alert = {}
    reader = ConnReader(args.conn)
    log(f"fast_rule démarré (facteur {bj.get('factor')}, bornes du {bj.get('calibrated_at')}), "
        f"fenêtre {WINDOW} s, pas {args.interval} s")
    t_end = time.time() + args.max_seconds if args.max_seconds else None
    while True:
        for r in reader.read_new():
            if not keep(r, ips):
                continue
            win[r['id.orig_h']].append((float(r['ts']), r['id.resp_h'], r['id.resp_p'], fnum(r.get('orig_bytes'))))
        now = time.time()
        for ip in ips:
            dq = win[ip]
            while dq and dq[0][0] < now - WINDOW:
                dq.popleft()
            if not dq:
                continue
            ft = features(dq)
            over = [f"{f}={ft[f]:g} (borne {bounds[ip][f]:g})" for f in FE if ft[f] > bounds[ip][f]]
            if over:
                if now - last_alert.get(ip, 0) > COOLDOWN:
                    line = (f"{datetime.fromtimestamp(now):%Y-%m-%d %H:%M:%S} ALERTE-RAPIDE {labels.get(ip, '?')} ({ip}) "
                            f"fenêtre {datetime.fromtimestamp(now - WINDOW):%Y-%m-%d %H:%M:%S} (+60 s) {', '.join(over)}")
                    with open(args.out, 'a', encoding='utf-8') as f:
                        f.write(line + '\n')
                    log(f"ALERTE-RAPIDE {ip}")
                last_alert[ip] = now       # l'épisode dure tant que la borne est dépassée
        if t_end and time.time() >= t_end:
            return
        time.sleep(args.interval)


def check(args):
    """Compare mes indicateurs sur [W, W+300) avec live_scores_v2.csv."""
    w0 = datetime.strptime(args.check, '%Y-%m-%d %H:%M:%S').timestamp()
    ips = set(json.load(open(args.bounds, encoding='utf-8'))['bounds'])
    rd = ConnReader(args.conn, from_start=True)
    per = {ip: [] for ip in ips}
    for r in rd.read_new():
        if keep(r, ips) and w0 <= float(r['ts']) < w0 + 300:
            per[r['id.orig_h']].append((float(r['ts']), r['id.resp_h'], r['id.resp_p'], fnum(r.get('orig_bytes'))))
    ref = {}
    with open(args.scores, encoding='utf-8', newline='') as f:
        for row in csv.DictReader(f):
            try:
                ws = datetime.strptime(row['window_start'], '%Y-%m-%d %H:%M:%S').timestamp()
            except ValueError:
                continue
            if abs(ws - w0) < 1 and row['src_ip'] in ips:
                ref[row['src_ip']] = row
    print(f"Fenêtre {args.check} (+5 min) : mes indicateurs  |  live_scores_v2.csv")
    for ip in sorted(ips):
        mine = features(per[ip])
        print(ip)
        for ft in FE:
            theirs = ref.get(ip, {}).get(ft, 'absent')
            print(f"   {ft:<18} {mine[ft]:>14g}  |  {theirs}")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--conn', default=CONN)
    ap.add_argument('--bounds', default=BOUNDS)
    ap.add_argument('--out', default=OUT)
    ap.add_argument('--scores', default=SCORES)
    ap.add_argument('--interval', type=float, default=10)
    ap.add_argument('--max-seconds', type=float, default=0)
    ap.add_argument('--check')
    a = ap.parse_args()
    try:
        check(a) if a.check else loop(a)
    except KeyboardInterrupt:
        pass
    except Exception as e:
        log(f"ERREUR : {e}")
        sys.exit(1)
