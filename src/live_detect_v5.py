#!/usr/bin/env python3
"""
Détection quasi temps réel à FENÊTRES GLISSANTES : toutes les minutes, score les 5 dernières
minutes terminées (fenêtre [T-5 min, T)), en lisant le conn.log COURANT de Zeek (et les archives
horaires si besoin). Avec --stride 300, on retrouve exactement les fenêtres alignées de
l'entraînement.

Pourquoi un délai de grâce : Zeek n'écrit une connexion qu'à sa FIN, avec l'horodatage de son
DEBUT. La fenêtre [W, W+5min) n'est donc complète qu'un peu après W+5min. Les connexions qui
durent plus longtemps que le délai de grâce manquent au moment du score (--grace, 90 s par
défaut). Les features et les modèles ne changent pas : seule la position de la fenêtre glisse d'une
minute à chaque passage (une même attaque est donc vue dans 5 fenêtres successives ; une
alerte par épisode et par équipement, sauf aggravation nette du score, pour ne pas la répéter).

Chaque fenêtre est scorée une seule fois (curseur). Tous les scores sont conservés dans
live_scores.csv, pour pouvoir les comparer ensuite à la collecte par archives (référence).

Usage (cron, chaque minute) :
    * * * * * cd /root && flock -n /tmp/live.lock python3 live_detect.py >> live.log 2>&1
"""

import argparse
import glob
import json
import os
import shutil
import sys
import time

import joblib
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from read_zeek_logs import read_zeek_log
from labtz import LAB_TZ
import numpy as np
from feature_engineering import (filter_scope, build_features, load_state, save_state,
                                 model_feature_columns, score_windows, FEATURE_OUTPUT_COLUMNS)

W = 300  # fenêtre de 5 min, en secondes
DEFAULT_COLS = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes",
                "total_resp_bytes", "mean_duration", "std_duration", "upload_download_ratio",
                "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio", "mean_interval",
                "n_novel_dst", "hour_sin", "hour_cos", "is_weekend"]
# v5 : 3 équipements de référence + 12 clones (même type = même modèle partagé)
DEVICES = {
    "192.168.1.16": "camera", "192.168.1.27": "camera", "192.168.1.28": "camera",
    "192.168.1.29": "camera", "192.168.1.31": "camera",
    "192.168.1.17": "printer", "192.168.1.24": "printer", "192.168.1.25": "printer",
    "192.168.1.26": "printer", "192.168.1.30": "printer",
    "192.168.1.18": "biometric", "192.168.1.32": "biometric", "192.168.1.33": "biometric",
    "192.168.1.34": "biometric", "192.168.1.35": "biometric",
}


def snapshot(path, tmp):
    """Copie le fichier en s'arrêtant à la dernière ligne complète (Zeek écrit en continu)."""
    with open(path, "rb") as f:
        data = f.read()
    k = data.rfind(b"\n")
    with open(tmp, "wb") as f:
        f.write(data[:k + 1])
    return tmp


def read_recent(zeek_root, since_epoch, tmp):
    """conn.log courant + archives écrites depuis since_epoch (elles contiennent des données utiles)."""
    archives = [p for p in glob.glob(os.path.join(zeek_root, "20*", "conn.*.log.gz"))
                if os.path.getmtime(p) >= since_epoch]
    frames = [read_zeek_log(p) for p in sorted(archives, key=os.path.getmtime)]
    cur = os.path.join(zeek_root, "current", "conn.log")
    if os.path.exists(cur):
        frames.append(read_zeek_log(snapshot(cur, tmp)))
    if not frames:
        return pd.DataFrame()
    return pd.concat(frames, ignore_index=True).drop_duplicates(subset="uid")


def window_features(sl, S0, T, state):
    """Features de la fenêtre [S0, T) : mêmes calculs que build_features.
    On recale la fenêtre sur un créneau de 5 min pour réutiliser build_features à l'identique,
    puis on remet les étiquettes (heure, nouveauté) à leur vraie valeur."""
    sl = sl[~((sl["proto"] == "udp") & (sl["id.resp_p"] == 67))]
    if len(sl) == 0:
        return pd.DataFrame(columns=FEATURE_OUTPUT_COLUMNS)
    for (src, dst), ts in sl.groupby(["id.orig_h", "id.resp_h"])["ts"].min().items():
        key = f"{src}|{dst}"
        state[key] = min(state.get(key, float("inf")), float(ts))
    delta = (S0 // W) * W - S0
    sh = sl.copy()
    sh["ts"] = sh["ts"] + delta
    sh["ts_dt"] = sh["ts_dt"] + pd.Timedelta(seconds=float(delta))
    f = build_features(sh, "5min", {})
    f["window_start"] = pd.Timestamp.fromtimestamp(S0, tz=LAB_TZ).tz_localize(None)
    hour = (S0 % 86400) / 3600.0
    f["hour_sin"] = np.sin(2 * np.pi * hour / 24)
    f["hour_cos"] = np.cos(2 * np.pi * hour / 24)
    f["is_weekend"] = int((((S0 // 86400) + 3) % 7) >= 5)
    cnt = {}
    for k, v in state.items():
        if S0 <= v < T:
            cnt[k.split("|")[0]] = cnt.get(k.split("|")[0], 0) + 1
    f["n_novel_dst"] = f["src_ip"].map(cnt).fillna(0).astype(int)
    return f


def decide_alert(episodes, dev, T, score, below, gap, escalate):
    """Regroupe les alertes d'un même épisode : tant qu'une fenêtre sous le seuil a eu lieu il y a
    moins de `gap` secondes, on ne ré-alerte pas, sauf si le score s'aggrave d'au moins `escalate`."""
    ep = episodes.get(dev)
    if ep and T - ep["last_T"] > gap:
        episodes.pop(dev)
        ep = None
    if not below:
        return 0
    if ep:
        alert = int(score <= ep["min"] - escalate)
        ep["min"], ep["last_T"] = min(ep["min"], score), T
        return alert
    episodes[dev] = {"last_T": T, "min": score}
    return 1


def main():
    ap = argparse.ArgumentParser(description="Détection quasi temps réel (fenêtres glissantes)")
    ap.add_argument("--zeek-root", default="/opt/zeek/logs")
    ap.add_argument("--model-dir", default="models_v5")
    ap.add_argument("--state-seed", default="dest_state_v4.json",
                    help="mémoire des destinations qui sert à initialiser celle du temps réel")
    ap.add_argument("--state", default="dest_state_live_v5.json")
    ap.add_argument("--cursor", default="live_cursor_v5.json")
    ap.add_argument("--scores", default="live_scores_v5.csv")
    ap.add_argument("--alerts", default="alerts_live_v5.log")
    ap.add_argument("--threshold", type=float, default=-0.03,
                    help="seuil d'alerte par défaut (alerte si score < seuil)")
    ap.add_argument("--thresholds", default="",
                    help="seuils par équipement, ex: camera=-0.05,printer=-0.07")
    ap.add_argument("--grace", type=int, default=90, help="délai de grâce en secondes")
    ap.add_argument("--stride", type=int, default=60,
                    help="pas entre deux fenêtres (60 = glissant, 300 = fenêtres alignées)")
    ap.add_argument("--gap", type=int, default=300,
                    help="un épisode d'alertes reste ouvert N secondes après sa dernière fenêtre sous le seuil")
    ap.add_argument("--escalate", type=float, default=0.03,
                    help="dans un même épisode (fenêtres consécutives sous le seuil), nouvelle "
                         "alerte seulement si le score est inférieur de cette marge au pire déjà vu")
    ap.add_argument("--max-backlog", type=int, default=10)
    ap.add_argument("--lab-subnet", default="192.168.1.0/24")
    ap.add_argument("--now", type=float, default=None, help="(tests) heure courante epoch")
    args = ap.parse_args()

    now = args.now if args.now is not None else time.time()
    per_dev = {}
    for item in filter(None, args.thresholds.split(",")):
        k, v = item.split("=")
        per_dev[k.strip()] = float(v)

    cursor = {}
    if os.path.exists(args.cursor):
        with open(args.cursor, encoding="utf-8") as f:
            cursor = json.load(f)
    last_T = cursor.get("last_T")
    episodes = cursor.get("episodes", {})   # équipement -> {"last_T", "min"} (fenêtres consécutives sous le seuil)

    def ready(T):
        # une fenêtre qui finit pile à l'heure attend aussi la compression de l'archive
        wait = max(args.grace, 150) if T % 3600 == 0 else args.grace
        return T + wait <= now

    Ts = []
    if last_T is None:
        T = int(now // args.stride) * args.stride
        while not ready(T):
            T -= args.stride
        Ts = [T]
    else:
        T = int(last_T) + args.stride
        while ready(T):
            Ts.append(T)
            T += args.stride
    if not Ts:
        return
    skipped = max(0, len(Ts) - args.max_backlog)
    Ts = Ts[-args.max_backlog:]
    span_start, span_end = Ts[0] - W, Ts[-1]

    df = read_recent(args.zeek_root, span_start, "/tmp/conn_live_snapshot_v5.log")
    if len(df):
        df = df[(df["ts"] >= span_start) & (df["ts"] < span_end)]
        df = filter_scope(df, args.lab_subnet)

    if not os.path.exists(args.state) and os.path.exists(args.state_seed):
        shutil.copy(args.state_seed, args.state)
    state = load_state(args.state)

    stamp = pd.Timestamp.fromtimestamp(now, tz=LAB_TZ)
    models, rows = {}, []
    for T in Ts:
        S0 = T - W
        sl = df[(df["ts"] >= S0) & (df["ts"] < T)] if len(df) else df
        if not len(sl):
            continue
        feats = window_features(sl, S0, T, state)
        if not len(feats):
            continue
        feats["std_duration"] = feats["std_duration"].fillna(0)
        for ip, g in feats.groupby("src_ip"):
            dev = DEVICES.get(ip)
            path = os.path.join(args.model_dir, f"isoforest_{dev}.joblib")
            if dev is None or not os.path.exists(path):
                continue
            if dev not in models:
                models[dev] = joblib.load(path)
            cols = model_feature_columns(args.model_dir, dev, DEFAULT_COLS)
            g = g.copy()
            g["score"] = score_windows(models[dev], g, cols).round(4)
            g["device"] = dev
            g["threshold"] = per_dev.get(dev, args.threshold)
            g["below"] = (g["score"] < g["threshold"]).astype(int)
            sc = float(g["score"].iloc[0])
            alert = decide_alert(episodes, ip, T, sc, bool(g["below"].iloc[0]), args.gap, args.escalate)
            g["alert"] = alert
            g["window_end_epoch"] = T
            g["scored_at"] = stamp.strftime("%Y-%m-%d %H:%M:%S")
            g["scored_epoch"] = round(now, 1)
            rows.append(g)
    save_state(args.state, state)

    n_alerts = 0
    if rows:
        out = pd.concat(rows, ignore_index=True)
        out.to_csv(args.scores, mode="a", header=not os.path.exists(args.scores), index=False)
        for _, r in out[out["alert"] == 1].iterrows():
            n_alerts += 1
            with open(args.alerts, "a", encoding="utf-8") as f:
                f.write(f"{r['scored_at']} ALERTE {r['device']} ({r['src_ip']}) "
                        f"fenêtre {r['window_start']} (+5 min) score {r['score']} "
                        f"(seuil {r['threshold']}) n_conns={r['n_conns']}\n")

    with open(args.cursor, "w", encoding="utf-8") as f:
        json.dump({"last_T": Ts[-1], "episodes": episodes}, f)

    print(f"{stamp:%Y-%m-%d %H:%M:%S} : {len(Ts)} fenêtre(s) scorée(s), "
          f"{n_alerts} alerte(s)" + (f", {skipped} ignorée(s) (retard)" if skipped else ""))


if __name__ == "__main__":
    main()
