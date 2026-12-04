#!/usr/bin/env python3
"""
Mesure le taux de faux positifs sur une période NORMALE que le modèle n'a jamais vue,
et montre comment il évolue selon le seuil de décision.

Pourquoi : le taux d'anomalies affiché à l'entraînement (5 %) vient du réglage
`contamination`, il ne mesure rien. Le vrai taux de faux positifs se mesure sur des
fenêtres normales postérieures à l'entraînement. Avec des fenêtres de 5 minutes il y a
288 fenêtres par jour et par équipement : 5 % de faux positifs = ~14 fausses alertes/jour.

Si --scenarios est fourni :
  - les fenêtres d'attaque (±1 fenêtre) sont retirées du jeu "normal" ;
  - les scores des fenêtres d'attaque sont utilisés pour montrer, pour chaque seuil,
    la part des attaques encore détectées (TPR).

Usage:
    python3 measure_fpr.py features_v3.csv --model-dir models_v3/ \
        --normal-from "2026-10-14 14:00:00" --scenarios attack_scenarios.csv
"""

import argparse
import json
import math

import joblib
import numpy as np
import pandas as pd

from feature_engineering import model_feature_columns, score_windows

DEVICES = {"camera": "192.168.1.16", "printer": "192.168.1.17", "biometric": "192.168.1.18"}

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

THRESHOLDS = [0.0, -0.01, -0.02, -0.03, -0.05, -0.07]


def wilson(k, n, z=1.96):
    """Intervalle de confiance à 95 % d'une proportion (Wilson)."""
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def load_training_period(model_dir):
    """Période d'entraînement mémorisée par train_isolation_forest.py (None si absente)."""
    try:
        with open(f"{model_dir}/training_summary.json", encoding="utf-8") as f:
            info = json.load(f).get("_training_period")
        return pd.Timestamp(info["period_start"]), pd.Timestamp(info["period_end"])
    except (FileNotFoundError, KeyError, TypeError):
        return None


def load_attack_windows(path, window):
    """Fenêtres (src_ip, window_start) couvertes par les attaques du fichier de scénarios."""
    if not path:
        return pd.DataFrame(columns=["src_ip", "window_start", "scenario_name"])
    sc = pd.read_csv(path)
    sc["attack_start"] = pd.to_datetime(sc["attack_start"], errors="coerce")
    sc["attack_end"] = pd.to_datetime(sc["attack_end"], errors="coerce")
    rows = []
    for _, r in sc.dropna(subset=["attack_start", "attack_end"]).iterrows():
        for w in pd.date_range(r["attack_start"].floor(window), r["attack_end"], freq=window):
            rows.append((r["src_ip"], w, r["scenario_name"]))
    return pd.DataFrame(rows, columns=["src_ip", "window_start", "scenario_name"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("features_csv")
    ap.add_argument("--model-dir", default="models_v3")
    ap.add_argument("--normal-from", required=True,
                    help="début de la période normale de test (postérieure à l'entraînement)")
    ap.add_argument("--normal-to", default=None)
    ap.add_argument("--scenarios", default=None, help="CSV des attaques (exclusion + positifs)")
    ap.add_argument("--window", default="5min")
    ap.add_argument("--top", type=int, default=8, help="faux positifs détaillés par équipement")
    args = ap.parse_args()

    df = pd.read_csv(args.features_csv)
    df["window_start"] = pd.to_datetime(df["window_start"])
    df["std_duration"] = df["std_duration"].fillna(0)

    attacks = load_attack_windows(args.scenarios, args.window)
    step = pd.Timedelta(args.window)
    windows_per_day = int(pd.Timedelta(days=1) / step)

    for label, ip in DEVICES.items():
        print("=" * 90)
        print(f"{label.upper()} ({ip})")
        print("=" * 90)
        try:
            model = joblib.load(f"{args.model_dir}/isoforest_{label}.joblib")
        except FileNotFoundError:
            print("  modèle introuvable, ignoré")
            continue

        cols = model_feature_columns(args.model_dir, label, FEATURE_COLUMNS)  # features propres à ce modèle
        dev = df[df["src_ip"] == ip].dropna(subset=cols)
        normal = dev[dev["window_start"] >= pd.Timestamp(args.normal_from)]
        if args.normal_to:
            normal = normal[normal["window_start"] <= pd.Timestamp(args.normal_to)]

        # Retirer les fenêtres d'attaque (±1 fenêtre : connexions longues à cheval)
        att_ip = attacks[attacks["src_ip"] == ip]["window_start"]
        near = set()
        for w in att_ip:
            near.update([w - step, w, w + step])
        n_before = len(normal)
        normal = normal[~normal["window_start"].isin(near)]
        if n_before != len(normal):
            print(f"  fenêtres d'attaque écartées du jeu normal : {n_before - len(normal)}")

        # Garde-fou qualité : octets à 0 malgré une activité soutenue = capture défaillante
        broken = (normal["n_conns"] >= 10) & (normal["total_orig_bytes"] == 0)
        if broken.any():
            print(f"  ATTENTION : {int(broken.sum())} fenêtres sans aucun octet malgré >=10 connexions "
                  f"(checksum offloading ?), retirées du jeu normal")
            normal = normal[~broken]

        if len(normal) == 0:
            print("  aucune fenêtre normale dans la période demandée")
            continue

        scores = score_windows(model, normal, cols)
        n = len(scores)
        days = n / windows_per_day
        print(f"  fenêtres normales testées : {n} (~{days:.1f} jour(s)) "
              f"du {normal['window_start'].min()} au {normal['window_start'].max()}")

        # Scores des fenêtres d'attaque (si disponibles) pour estimer le taux de détection
        att_scores = np.array([])
        att_rows = dev.merge(attacks[attacks["src_ip"] == ip][["window_start"]].drop_duplicates(),
                             on="window_start")
        if len(att_rows):
            att_scores = score_windows(model, att_rows, cols)

        print(f"\n  {'seuil':>7} | {'faux positifs':>14} | {'IC 95 %':>16} | {'fausses alertes/jour':>20}"
              + (f" | {'attaques détectées':>18}" if len(att_scores) else ""))
        for th in THRESHOLDS:
            k = int((scores < th).sum())
            lo, hi = wilson(k, n)
            line = (f"  {th:>7.2f} | {k:>5}/{n:<5} {k/n*100:5.2f}% | "
                    f"[{lo*100:5.2f}-{hi*100:5.2f}%] | {k/n*windows_per_day:>20.1f}")
            if len(att_scores):
                line += f" | {int((att_scores < th).sum()):>8}/{len(att_scores):<9}"
            print(line)
        print("  (seuil 0.00 = comportement par défaut du modèle ; plus le seuil est négatif, plus il est strict)")

        print("\n  Seuil à retenir pour un nombre d'alertes/jour visé (quantile des scores normaux) :")
        for a in (0.5, 1, 2, 5):
            p = a / windows_per_day
            th = float(np.quantile(scores, p))
            line = f"  {a:>4} alerte(s)/jour -> seuil {th:7.3f}"
            if len(att_scores):
                line += f" | attaques détectées : {int((att_scores < th).sum())}/{len(att_scores)}"
            if n * p < 5:
                line += "  (estimation peu fiable : moins de 5 fenêtres dans la queue, attendre plus de jours)"
            print(line)
        print("  (choisir le seuil sur une partie de la période et mesurer le taux final sur une autre)")

        if len(att_scores):
            print(f"  scores des fenêtres d'attaque : min {att_scores.min():.3f}, max {att_scores.max():.3f} "
                  f"| scores normaux : 5e centile {np.percentile(scores, 5):.3f}, médiane {np.median(scores):.3f}")

        flagged = normal.assign(score=scores)[scores < 0].sort_values("score").head(args.top)
        if len(flagged):
            print(f"\n  Faux positifs les plus marqués (seuil 0) :")
            show_cols = ["window_start", "score", "n_conns", "n_unique_dst", "n_unique_ports",
                         "total_orig_bytes", "total_resp_bytes", "mean_duration", "mean_interval", "n_novel_dst"]
            print(flagged[show_cols].to_string(index=False, float_format=lambda x: f"{x:.3f}"))
            fp_all = normal[scores < 0]
            print(f"\n  Répartition par minute de l'heure (un pic à 0 ou 55 signalerait un artefact de rotation) :")
            print("  " + str(fp_all["window_start"].dt.minute.value_counts().sort_index().to_dict()))
            print(f"\n  Répartition par heure du jour, heure locale du lab (concentration = régime horaire non appris) :")
            print("  " + str(fp_all["window_start"].dt.hour.value_counts().sort_index().to_dict()))

        # Dérive : quelles features ont une distribution différente entre l'entraînement et ce jeu normal ?
        period = load_training_period(args.model_dir)
        if period is not None:
            try:
                from scipy.stats import ks_2samp
                train = dev[(dev["window_start"] >= period[0]) & (dev["window_start"] <= period[1])]
                train = train[~train["window_start"].isin(near)]
                rows = []
                for c in cols:
                    stat = ks_2samp(train[c], normal[c]).statistic
                    rows.append((c, stat, train[c].median(), normal[c].median()))
                rows.sort(key=lambda r: -r[1])
                print(f"\n  Dérive entraînement -> test (KS : 0 = distributions identiques, 1 = totalement différentes) :")
                print(f"  {'feature':<24} {'KS':>5} {'médiane entraîn.':>18} {'médiane test':>14}")
                for c, ks, m1, m2 in rows[:5]:
                    print(f"  {c:<24} {ks:>5.2f} {m1:>18.3f} {m2:>14.3f}")
            except ImportError:
                print("  (scipy absent : diagnostic de dérive ignoré)")


if __name__ == "__main__":
    main()
