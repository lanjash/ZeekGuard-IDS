#!/usr/bin/env python3
"""
Vérification de santé du dataset features_training.csv avant entraînement.

Usage:
    python3 check_dataset.py features_training.csv
"""

import sys
import pandas as pd

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "features_training.csv"
    df = pd.read_csv(path)
    df["window_start"] = pd.to_datetime(df["window_start"])

    print(f"=== Vue d'ensemble ===")
    print(f"Nombre total de lignes : {len(df)}")
    print(f"Période couverte : {df['window_start'].min()} -> {df['window_start'].max()}")
    duree = df["window_start"].max() - df["window_start"].min()
    print(f"Durée couverte : {duree}")

    print(f"\n=== Répartition par IP source (équipement) ===")
    counts = df["src_ip"].value_counts()
    print(counts.to_string())

    print(f"\n=== Continuité temporelle par IP (détection de trous) ===")
    for ip in counts.index:
        sub = df[df["src_ip"] == ip].sort_values("window_start")
        gaps = sub["window_start"].diff().dt.total_seconds() / 60  # en minutes
        max_gap = gaps.max()
        n_gaps_over_15min = (gaps > 15).sum()
        print(f"{ip}: {len(sub)} fenêtres, écart max entre 2 points = {max_gap:.1f} min, "
              f"{n_gaps_over_15min} interruption(s) > 15 min")

    print(f"\n=== Statistiques descriptives par IP (pour repérer des valeurs aberrantes) ===")
    numeric_cols = ["n_conns", "n_unique_dst", "total_orig_bytes", "total_resp_bytes",
                     "upload_download_ratio", "mean_interval"]
    for ip in counts.index:
        sub = df[df["src_ip"] == ip]
        print(f"\n--- {ip} ---")
        print(sub[numeric_cols].describe().loc[["mean", "std", "min", "max"]].to_string())

    print(f"\n=== Valeurs manquantes ===")
    print(df.isna().sum().to_string())


if __name__ == "__main__":
    main()
