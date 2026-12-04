#!/usr/bin/env python3
"""
Teste si le modèle Isolation Forest entraîné détecte une attaque simulée,
en recalculant les features sur une fenêtre de temps précise (celle où
l'attaque a été lancée) et en la faisant passer par le modèle.

Usage:
    python3 test_attack_detection.py conn.log \
        --device camera --model-dir models/ \
        --attack-start "2026-09-28 10:00:00" --attack-end "2026-09-28 10:05:00" \
        --src-ip 192.168.1.16
"""

import argparse
import sys

import joblib
import numpy as np
import pandas as pd

sys.path.insert(0, ".")
from read_zeek_logs import read_zeek_log
from feature_engineering import filter_scope, build_features, load_state, model_feature_columns, score_windows

FEATURE_COLUMNS = [
    "n_conns", "n_unique_dst", "n_unique_ports",
    "total_orig_bytes", "total_resp_bytes",
    "mean_duration", "std_duration",
    "upload_download_ratio",
    "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio",
    "mean_interval",
    "n_novel_dst",
    "hour_sin", "hour_cos", "is_weekend",
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("conn_log")
    parser.add_argument("--device", required=True, choices=["camera", "printer", "biometric"])
    parser.add_argument("--model-dir", default="models")
    parser.add_argument("--src-ip", required=True, help="IP de l'équipement testé")
    parser.add_argument("--attack-start", required=True, help="ex: '2026-09-28 10:00:00'")
    parser.add_argument("--attack-end", required=True, help="ex: '2026-09-28 10:05:00'")
    parser.add_argument("--window", default="5min")
    parser.add_argument("--state", default=None,
                        help="mémoire des destinations déjà vues (dest_state.json du collecteur). "
                             "Sans elle, la nouveauté n'est calculée que sur le fichier testé.")
    args = parser.parse_args()

    print(f"Lecture de {args.conn_log} ...")
    df = read_zeek_log(args.conn_log)
    df = filter_scope(df, "192.168.1.0/24")

    features = build_features(df, args.window, load_state(args.state))  # copie en mémoire : le fichier d'état n'est pas modifié
    features["window_start"] = pd.to_datetime(features["window_start"])

    start = pd.to_datetime(args.attack_start)
    end = pd.to_datetime(args.attack_end)

    window = features[
        (features["src_ip"] == args.src_ip) &
        (features["window_start"] >= start) &
        (features["window_start"] <= end)
    ]

    if len(window) == 0:
        print(f"Aucune fenêtre trouvée pour {args.src_ip} entre {start} et {end}.")
        print("Vérifiez que conn.log couvre bien cette période, et que l'IP est correcte.")
        return

    model_path = f"{args.model_dir}/isoforest_{args.device}.joblib"
    model = joblib.load(model_path)
    print(f"Modèle chargé : {model_path}\n")

    window = window.copy()
    window["std_duration"] = window["std_duration"].fillna(0)
    cols = model_feature_columns(args.model_dir, args.device, FEATURE_COLUMNS)

    scores = score_windows(model, window, cols)
    predictions = np.where(scores < 0, -1, 1)   # même règle que predict() : score < 0 = anomalie

    print(f"{'='*100}")
    print(f"RÉSULTAT — {len(window)} fenêtre(s) testée(s) pendant la période d'attaque simulée")
    print(f"{'='*100}\n")

    for i, (_, row) in enumerate(window.iterrows()):
        verdict = "🚨 ANOMALIE DÉTECTÉE" if predictions[i] == -1 else "✅ jugée normale"
        print(f"[{row['window_start']}] score={scores[i]:.4f} -> {verdict}")
        print(f"    n_conns={row['n_conns']:.0f}  n_unique_dst={row['n_unique_dst']:.0f}  "
              f"n_unique_ports={row['n_unique_ports']:.0f}  "
              f"total_orig_bytes={row['total_orig_bytes']:.0f}\n")

    n_detected = (predictions == -1).sum()
    print(f"{'='*100}")
    print(f"BILAN : {n_detected}/{len(window)} fenêtre(s) détectée(s) comme anormale(s) "
          f"pendant la période d'attaque.")
    print(f"{'='*100}")


if __name__ == "__main__":
    main()
