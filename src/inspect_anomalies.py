#!/usr/bin/env python3
"""
Inspecte les points que chaque modèle Isolation Forest a flaggés comme
anormaux dans le jeu d'entraînement, pour vérifier qu'ils correspondent
à de vraies irrégularités plausibles plutôt qu'à du bruit incohérent.

Usage:
    python3 inspect_anomalies.py features_training.csv --model-dir models/
"""

import argparse
from pathlib import Path

import joblib
import pandas as pd

EXCLUDED_IPS = ["192.168.1.14", "192.168.1.10", "192.168.1.11"]

DEVICE_LABELS = {
    "192.168.1.16": "camera",
    "192.168.1.17": "printer",
    "192.168.1.18": "biometric",
}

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
    parser.add_argument("features_csv")
    parser.add_argument("--model-dir", default="models")
    parser.add_argument("--top-n", type=int, default=10,
                        help="Nombre de lignes les plus anormales à afficher par équipement")
    args = parser.parse_args()

    df = pd.read_csv(args.features_csv)
    df["window_start"] = pd.to_datetime(df["window_start"])
    df = df[~df["src_ip"].isin(EXCLUDED_IPS)].copy()
    df["std_duration"] = df["std_duration"].fillna(0)

    model_dir = Path(args.model_dir)

    for ip, label in DEVICE_LABELS.items():
        model_path = model_dir / f"isoforest_{label}.joblib"
        if not model_path.exists():
            print(f"[{label}] Modèle introuvable ({model_path}), ignoré.")
            continue

        model = joblib.load(model_path)
        group = df[df["src_ip"] == ip].copy()
        if len(group) == 0:
            continue

        from feature_engineering import model_feature_columns, score_windows
        cols = model_feature_columns(args.model_dir, label, FEATURE_COLUMNS)
        group["anomaly_score"] = score_windows(model, group, cols)  # plus bas = plus anormal
        group["is_anomaly"] = group["anomaly_score"] < 0

        print(f"\n{'='*100}")
        print(f"=== {label.upper()} ({ip}) — {group['is_anomaly'].sum()} anomalies sur {len(group)} points ===")
        print(f"{'='*100}")

        anomalies = group[group["is_anomaly"]].sort_values("anomaly_score").head(args.top_n)
        display_cols = ["window_start", "anomaly_score", "n_conns", "n_unique_dst",
                         "total_orig_bytes", "total_resp_bytes", "upload_download_ratio",
                         "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio",
                         "mean_interval"]
        print(anomalies[display_cols].to_string(index=False))

        # Comparaison rapide avec les statistiques "normales" (non anormales) pour contexte
        normal = group[~group["is_anomaly"]]
        print(f"\n--- Pour comparaison, moyennes sur les points jugés NORMAUX ---")
        print(normal[["n_conns", "n_unique_dst", "total_orig_bytes", "total_resp_bytes",
                       "upload_download_ratio"]].mean().to_string())


if __name__ == "__main__":
    main()
