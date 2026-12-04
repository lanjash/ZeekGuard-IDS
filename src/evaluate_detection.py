#!/usr/bin/env python3
"""
Évaluation systématique de la détection : charge une liste de scénarios
d'attaque (période + équipement testé), calcule les features sur chaque
fenêtre, fait passer par le modèle correspondant, et produit un bilan
global (taux de détection, faux positifs de référence, matrice résumée).

Le fichier de scénarios est un CSV avec les colonnes :
    device,src_ip,attack_start,attack_end,scenario_name

Usage:
    python3 evaluate_detection.py conn.log attack_scenarios.csv \
        --model-dir models/ --training-summary models/training_summary.json
"""

import argparse
import json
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
    parser.add_argument("scenarios_csv",
                        help="CSV: device,src_ip,attack_start,attack_end,scenario_name")
    parser.add_argument("--model-dir", default="models")
    parser.add_argument("--training-summary", default="models/training_summary.json")
    parser.add_argument("--window", default="5min")
    parser.add_argument("--state", default=None,
                        help="mémoire des destinations déjà vues (dest_state.json du collecteur)")
    args = parser.parse_args()

    print(f"Lecture de {args.conn_log} ...")
    df = read_zeek_log(args.conn_log)
    df = filter_scope(df, "192.168.1.0/24")
    features = build_features(df, args.window, load_state(args.state))
    features["window_start"] = pd.to_datetime(features["window_start"])
    features["std_duration"] = features["std_duration"].fillna(0)

    scenarios = pd.read_csv(args.scenarios_csv)
    scenarios["attack_start"] = pd.to_datetime(scenarios["attack_start"])
    scenarios["attack_end"] = pd.to_datetime(scenarios["attack_end"])
    # Une attaque démarrée en milieu de fenêtre appartient à la fenêtre qui la contient
    scenarios["attack_start"] = scenarios["attack_start"].dt.floor(args.window)

    models = {}
    results = []

    for _, sc in scenarios.iterrows():
        device = sc["device"]
        if device not in models:
            models[device] = joblib.load(f"{args.model_dir}/isoforest_{device}.joblib")
        model = models[device]

        window = features[
            (features["src_ip"] == sc["src_ip"]) &
            (features["window_start"] >= sc["attack_start"]) &
            (features["window_start"] <= sc["attack_end"])
        ]

        if len(window) == 0:
            results.append({
                "scenario": sc["scenario_name"], "device": device, "src_ip": sc["src_ip"],
                "n_windows": 0, "n_detected": 0, "detection_rate": None,
                "status": "AUCUNE DONNÉE (vérifier la période/le log)"
            })
            continue

        cols = model_feature_columns(args.model_dir, device, FEATURE_COLUMNS)
        predictions = np.where(score_windows(model, window, cols) < 0, -1, 1)
        n_detected = int((predictions == -1).sum())

        results.append({
            "scenario": sc["scenario_name"], "device": device, "src_ip": sc["src_ip"],
            "n_windows": len(window), "n_detected": n_detected,
            "detection_rate": round(n_detected / len(window), 2),
            "status": "DÉTECTÉ" if n_detected > 0 else "MANQUÉ",
        })

    results_df = pd.DataFrame(results)

    print(f"\n{'='*100}")
    print("BILAN PAR SCÉNARIO")
    print(f"{'='*100}")
    print(results_df.to_string(index=False))

    # Taux de vrais positifs global (sur les scénarios avec données)
    valid = results_df[results_df["n_windows"] > 0]
    if len(valid) > 0:
        tpr = valid["n_detected"].sum() / valid["n_windows"].sum()
        print(f"\nTaux de détection global (vrais positifs) : {tpr*100:.1f}% "
              f"({valid['n_detected'].sum()}/{valid['n_windows'].sum()} fenêtres d'attaque détectées)")

    # Rappel du taux de faux positifs de référence (mesuré à l'entraînement, sur du trafic normal)
    try:
        with open(args.training_summary) as f:
            summary = json.load(f)
        print(f"\nPour mémoire, part de fenêtres marquées à l'entraînement (fixée par le réglage contamination ; ce n'est PAS un taux de faux positifs, voir measure_fpr.py) :")
        for device, info in summary.items():
            if device.startswith("_"):
                continue  # métadonnées (période d'entraînement), pas un équipement
            print(f"  {device}: {info['anomaly_rate_in_training']*100:.1f}%")
    except FileNotFoundError:
        pass

    results_df.to_csv("evaluation_results.csv", index=False)
    print(f"\nRésultats détaillés exportés dans evaluation_results.csv")


if __name__ == "__main__":
    main()
