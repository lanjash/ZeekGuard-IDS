#!/usr/bin/env python3
"""
Entraînement d'un modèle Isolation Forest par équipement (caméra, imprimante,
lecteur biométrique), à partir des features Zeek agrégées.

Exclut du dataset PRTG (.14, l'outil de supervision lui-même, pas un objet
connecté à surveiller) et les IP résiduelles de tests manuels (.10, .11).

Usage:
    python3 train_isolation_forest.py features_training.csv \
        --contamination 0.05 \
        --output-dir models/
"""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from feature_engineering import SeasonalIsolationForest, SEASONAL_FEATURES

# IP à exclure : outil de supervision (pas un objet connecté) et résidus de tests manuels
EXCLUDED_IPS = ["192.168.1.14", "192.168.1.10", "192.168.1.11"]

# Nom lisible par équipement (pour les rapports et graphiques)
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


# --- phase 2 : les 15 équipements, regroupés par TYPE (un modèle partagé par type) ---
DEVICE_LABELS.update({
    "192.168.1.27": "camera", "192.168.1.28": "camera", "192.168.1.29": "camera", "192.168.1.31": "camera",
    "192.168.1.24": "printer", "192.168.1.25": "printer", "192.168.1.26": "printer", "192.168.1.30": "printer",
    "192.168.1.32": "biometric", "192.168.1.33": "biometric", "192.168.1.34": "biometric", "192.168.1.35": "biometric",
})


def load_and_clean(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    df["window_start"] = pd.to_datetime(df["window_start"])

    before = len(df)
    df = df[~df["src_ip"].isin(EXCLUDED_IPS)].copy()
    print(f"Exclusion PRTG/résidus de test : {before} -> {len(df)} lignes")

    # std_duration est NaN quand une fenêtre n'a qu'une seule connexion
    # (l'écart-type n'a pas de sens sur un point unique) -> on le traite comme
    # "aucune variabilité observée", donc 0, plutôt que de supprimer la ligne
    df["std_duration"] = df["std_duration"].fillna(0)

    missing = df[FEATURE_COLUMNS].isna().sum().sum()
    if missing > 0:
        print(f"Attention : {missing} valeurs manquantes résiduelles détectées, lignes supprimées")
        df = df.dropna(subset=FEATURE_COLUMNS)

    return df


def restrict_training_period(df, start=None, end=None, warmup_hours=0, scenarios_csv=None, margin_min=5):
    """
    Ne garde que des données représentatives du comportement NORMAL :
      - warmup_hours : écarte le début de l'historique (la mémoire des destinations vues
        est vide au départ, donc n_novel_dst y est artificiellement élevé)
      - start / end : bornes de la période saine (ex. avant la panne d'offloading)
      - scenarios_csv : retire les fenêtres des attaques simulées (± margin_min minutes)
        pour que le modèle n'apprenne jamais d'attaque
    """
    info = {"rows_before": int(len(df))}
    if warmup_hours > 0:
        t0 = df["window_start"].min()
        df = df[df["window_start"] >= t0 + pd.Timedelta(hours=warmup_hours)]
        info["warmup_hours"] = warmup_hours
    if start:
        df = df[df["window_start"] >= pd.Timestamp(start)]
    if end:
        df = df[df["window_start"] <= pd.Timestamp(end)]

    n_excluded = 0
    if scenarios_csv:
        sc = pd.read_csv(scenarios_csv)
        sc["attack_start"] = pd.to_datetime(sc["attack_start"], errors="coerce")
        sc["attack_end"] = pd.to_datetime(sc["attack_end"], errors="coerce")
        margin = pd.Timedelta(minutes=margin_min)
        for _, row in sc.dropna(subset=["attack_start", "attack_end"]).iterrows():
            hit = ((df["src_ip"] == row["src_ip"])
                   & (df["window_start"] >= row["attack_start"] - margin)
                   & (df["window_start"] <= row["attack_end"] + margin))
            n_excluded += int(hit.sum())
            df = df[~hit]
        print(f"Fenêtres d'attaque retirées de l'entraînement : {n_excluded}")
    info.update({"rows_after": int(len(df)), "attack_windows_excluded": n_excluded,
                 "period_start": str(df["window_start"].min()), "period_end": str(df["window_start"].max())})
    print(f"Période d'entraînement : {info['period_start']} -> {info['period_end']} "
          f"({info['rows_before']} -> {info['rows_after']} lignes)")
    return df, info


def train_per_device(df: pd.DataFrame, contamination: float, output_dir: Path, period_info=None,
                     model_type="seasonal"):
    output_dir.mkdir(parents=True, exist_ok=True)
    summary = {}

    for ip, group in ((k, g.drop(columns="_type")) for k, g in df.assign(_type=df["src_ip"].map(DEVICE_LABELS)).dropna(subset=["_type"]).groupby("_type")):
        label = DEVICE_LABELS.get(ip, ip)
        if len(group) < 30:
            print(f"[{label}] Trop peu de données ({len(group)} points), entraînement ignoré.")
            continue

        if model_type == "seasonal":
            cols_used = SEASONAL_FEATURES
            model = SeasonalIsolationForest(features=cols_used, contamination=contamination).fit(group)
            scores = model.decision_function(group)
            predictions = model.predict(group)
        else:
            cols_used = FEATURE_COLUMNS
            X = group[cols_used].values
            model = IsolationForest(n_estimators=200, contamination=contamination,
                                    random_state=42, n_jobs=-1)
            model.fit(X)
            scores = model.decision_function(X)          # plus haut = plus normal
            predictions = model.predict(X)                 # 1 = normal, -1 = anomalie
        n_anomalies = int((predictions == -1).sum())

        model_path = output_dir / f"isoforest_{label}.joblib"
        joblib.dump(model, model_path)

        summary[label] = {
            "src_ip": ",".join(sorted(group["src_ip"].unique())),
            "n_training_points": len(group),
            "n_flagged_as_anomaly_in_training": n_anomalies,
            "anomaly_rate_in_training": round(n_anomalies / len(group), 4),
            "score_min": round(float(scores.min()), 4),
            "score_max": round(float(scores.max()), 4),
            "score_mean": round(float(scores.mean()), 4),
            "model_path": str(model_path),
            "feature_columns": cols_used,
            "model_type": model_type,
        }

        print(f"[{label}] {len(group)} points, {n_anomalies} anomalies détectées dans le "
              f"jeu d'entraînement lui-même ({summary[label]['anomaly_rate_in_training']*100:.1f}%), "
              f"modèle sauvegardé -> {model_path}")

    if period_info:
        summary["_training_period"] = period_info
    summary_path = output_dir / "training_summary.json"
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\nRésumé d'entraînement écrit dans {summary_path}")

    return summary


def main():
    parser = argparse.ArgumentParser(description="Entraînement Isolation Forest par équipement")
    parser.add_argument("features_csv", help="Chemin vers features_training.csv")
    parser.add_argument("--contamination", type=float, default=0.05,
                        help="Proportion attendue d'anomalies dans les données d'entraînement "
                             "(défaut: 0.05 = 5%%). Doit rester basse : le jeu d'entraînement "
                             "est supposé représenter un comportement normal.")
    parser.add_argument("--output-dir", type=str, default="models",
                        help="Dossier de sortie pour les modèles et le résumé (défaut: models/)")
    parser.add_argument("--model-type", choices=["seasonal", "plain"], default="seasonal",
                        help="seasonal : Isolation Forest sur les écarts au profil horaire (défaut) ; "
                             "plain : Isolation Forest classique sur les valeurs brutes")
    parser.add_argument("--start", default=None, help="début de la période saine (ex. '2026-09-20 00:00:00')")
    parser.add_argument("--end", default=None, help="fin de la période saine (ex. '2026-10-01 11:30:00')")
    parser.add_argument("--warmup-hours", type=float, default=24,
                        help="heures écartées au début de l'historique (défaut: 24)")
    parser.add_argument("--exclude-scenarios", default=None,
                        help="CSV des attaques simulées (colonnes src_ip, attack_start, attack_end) "
                             "dont les fenêtres sont retirées de l'entraînement")
    args = parser.parse_args()

    df = load_and_clean(args.features_csv)
    df, period_info = restrict_training_period(
        df, args.start, args.end, args.warmup_hours, args.exclude_scenarios)
    period_info["contamination"] = args.contamination
    train_per_device(df, args.contamination, Path(args.output_dir), period_info, args.model_type)


if __name__ == "__main__":
    main()
