#!/usr/bin/env python3
"""
Collecte des features à partir des ARCHIVES horaires de Zeek (conn.*.log.gz).

Pourquoi des archives et pas le conn.log courant : Zeek écrit une connexion dans le
fichier horaire où elle SE TERMINE, avec l'horodatage de son DEBUT. Une connexion
commencée à 12:58 et finie à 13:01 se retrouve dans le fichier de 13h. Calculer les
features sur le seul fichier courant fabrique donc des fenêtres incomplètes en bout
d'heure (ex. 12:55) qui écrasent les fenêtres correctes.

Principe retenu : l'heure h n'est traitée que lorsque l'archive de l'heure h+1 existe.
On lit les deux fichiers (h + h+1, pour récupérer les connexions à cheval sur la
rotation) et on ne conserve que les fenêtres appartenant à l'heure h.

Le traitement est rejouable : chaque heure n'est traitée qu'une fois (fichier "done"),
la sortie est dédoublonnée, et la mémoire des destinations (--state) garde toujours le
premier instant vu. Le même script sert au rattrapage de l'historique et à la collecte
au fil de l'eau.

Usage:
    python3 collect_features.py --out /root/features_v3.csv \
        --state /root/dest_state.json --done /root/collect_done.txt \
        --since 2026-09-20
"""

import argparse
import glob
import os
import re
import sys
from datetime import datetime, timedelta

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from read_zeek_logs import read_zeek_log
from feature_engineering import filter_scope, build_features, load_state, save_state

NAME_RE = re.compile(r"conn\.(\d{2}):(\d{2}):(\d{2})-(\d{2}):(\d{2}):(\d{2})\.log\.gz$")


def archive_bounds(path):
    """Début et fin (heure locale) d'une archive, déduits de son nom."""
    day = datetime.strptime(os.path.basename(os.path.dirname(path)), "%Y-%m-%d")
    h1, m1, s1, h2, m2, s2 = map(int, NAME_RE.search(os.path.basename(path)).groups())
    start = day + timedelta(hours=h1, minutes=m1, seconds=s1)
    end = day + timedelta(hours=h2, minutes=m2, seconds=s2)
    if end <= start:
        end += timedelta(days=1)
    return start, end


def list_archives(root, since):
    paths = [p for p in glob.glob(os.path.join(root, "20*", "conn.*.log.gz"))
             if NAME_RE.search(os.path.basename(p))]
    paths.sort(key=lambda p: archive_bounds(p)[0])
    if since:
        limit = datetime.strptime(since, "%Y-%m-%d")
        paths = [p for p in paths if archive_bounds(p)[0] >= limit]
    return paths


def main():
    ap = argparse.ArgumentParser(description="Collecte de features depuis les archives Zeek")
    ap.add_argument("--archive-root", default="/opt/zeek/logs")
    ap.add_argument("--out", required=True, help="CSV de features cumulé")
    ap.add_argument("--state", required=True, help="mémoire des destinations déjà vues (JSON)")
    ap.add_argument("--done", required=True, help="liste des archives déjà traitées")
    ap.add_argument("--window", default="5min")
    ap.add_argument("--lab-subnet", default="192.168.1.0/24")
    ap.add_argument("--since", default=None, help="ignorer les archives antérieures (AAAA-MM-JJ)")
    args = ap.parse_args()

    archives = list_archives(args.archive_root, args.since)
    done = set()
    if os.path.exists(args.done):
        with open(args.done, encoding="utf-8") as f:
            done = {line.strip() for line in f if line.strip()}

    state = load_state(args.state)
    new_rows, n_hours = [], 0

    # La dernière archive n'est jamais traitée seule : on attend la suivante.
    for i in range(len(archives) - 1):
        cur, nxt = archives[i], archives[i + 1]
        if cur in done:
            continue
        start, end = archive_bounds(cur)
        frames = [read_zeek_log(cur)]
        if archive_bounds(nxt)[0] == end:  # fichier suivant contigu
            frames.append(read_zeek_log(nxt))
        df = pd.concat(frames, ignore_index=True)
        df = filter_scope(df, args.lab_subnet)
        if len(df) > 0:
            feats = build_features(df, args.window, state)
            feats = feats[(feats["window_start"] >= start) & (feats["window_start"] < end)]
            if len(feats):
                new_rows.append(feats)
        done.add(cur)
        n_hours += 1

    if not new_rows:
        print(f"{datetime.now():%Y-%m-%d %H:%M:%S} : aucune heure close à traiter "
              f"({len(archives)} archives, {len(done)} déjà traitées)")
        return

    new = pd.concat(new_rows, ignore_index=True)
    new["window_start"] = pd.to_datetime(new["window_start"])
    if os.path.exists(args.out):
        old = pd.read_csv(args.out)
        old["window_start"] = pd.to_datetime(old["window_start"])
        new = pd.concat([old, new], ignore_index=True)
    new = (new.drop_duplicates(subset=["window_start", "src_ip"], keep="last")
              .sort_values(["window_start", "src_ip"]))
    new.to_csv(args.out, index=False)

    save_state(args.state, state)  # avant "done" : en cas d'arrêt, on retraite sans dégât
    with open(args.done, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(done)) + "\n")

    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} : {n_hours} heure(s) traitée(s), "
          f"{len(new)} lignes au total dans {args.out}")


if __name__ == "__main__":
    main()
