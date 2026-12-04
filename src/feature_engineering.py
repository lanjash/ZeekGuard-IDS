#!/usr/bin/env python3
"""
Feature engineering à partir de conn.log Zeek.

Transforme les connexions brutes en features comportementales agrégées
par (IP source, fenêtre temporelle), utilisables pour un modèle
d'apprentissage non supervisé (Isolation Forest, Auto-encodeur, etc.).

Usage:
    python3 feature_engineering.py /opt/zeek/logs/current/conn.log \
        --lab-subnet 192.168.1.0/24 \
        --window 5min \
        --csv-out features.csv
"""

import argparse
import ipaddress
import json
import os
import numpy as np
import pandas as pd
from pathlib import Path
from read_zeek_logs import read_zeek_log
from labtz import LAB_TZ


def filter_scope(df: pd.DataFrame, lab_subnet: str) -> pd.DataFrame:
    """
    Restreint le dataset aux connexions dont l'IP source appartient
    au périmètre du lab (exclut le trafic hors-scope, ex: infra prod
    OPNsense capté par erreur via un port WAN mirroré).
    Exclut aussi les connexions incomplètes (vues partiellement par Zeek,
    conn_state == 'OTH' sans paquets réellement observés).
    """
    net = ipaddress.ip_network(lab_subnet)

    def in_scope(ip):
        try:
            return ipaddress.ip_address(ip) in net
        except (ValueError, TypeError):
            return False

    before = len(df)
    df = df[df["id.orig_h"].apply(in_scope)].copy()
    after_scope = len(df)

    # Exclure les connexions "vues à moitié" (pas de paquet réellement observé)
    if "orig_pkts" in df.columns:
        df = df[df["orig_pkts"].fillna(0) > 0]
    after_valid = len(df)

    print(f"Filtrage : {before} -> {after_scope} (périmètre lab) -> {after_valid} (connexions valides)")
    return df


FEATURE_OUTPUT_COLUMNS = [
    "window_start", "src_ip", "n_conns", "n_unique_dst", "n_unique_ports",
    "total_orig_bytes", "total_resp_bytes", "mean_duration", "std_duration",
    "upload_download_ratio", "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio",
    "mean_interval", "n_novel_dst", "hour_sin", "hour_cos", "is_weekend",
]


SEASONAL_FEATURES = [
    "n_conns", "n_unique_dst", "n_unique_ports",
    "total_orig_bytes", "total_resp_bytes",
    "mean_duration", "std_duration",
    "upload_download_ratio",
    "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio",
    "mean_interval", "n_novel_dst",
]


def slot_of(df):
    """Créneau horaire d'une fenêtre : 0-23 en jour ouvré, 24-47 le week-end (heure UTC)."""
    angle = np.arctan2(df["hour_sin"].to_numpy(dtype=float), df["hour_cos"].to_numpy(dtype=float))
    hour = np.floor(((angle / (2 * np.pi)) * 24) % 24 + 1e-6).astype(int)
    return df["is_weekend"].to_numpy(dtype=int) * 24 + hour


class SeasonalIsolationForest:
    """
    Isolation Forest appliquée aux ECARTS à un profil horaire, plutôt qu'aux valeurs brutes.

    Un équipement a souvent plusieurs régimes légitimes (heures de pointe, nuit, week-end).
    Une Isolation Forest classique les voit comme des raretés : elle coupe une feature à la
    fois et ne sait pas qu'une cadence élevée est normale à CETTE heure. Ici chaque feature
    est d'abord diminuée de sa médiane d'entraînement pour le créneau de la fenêtre
    (jour ouvré / week-end x heure) ; le modèle apprend la forme des écarts, qui est la même
    à toute heure. Un créneau trop peu observé retombe sur la médiane du type de jour.
    """
    uses_dataframe = True

    def __init__(self, features=None, contamination=0.05, n_estimators=200,
                 random_state=42, min_slot_samples=12):
        self.features = list(features or SEASONAL_FEATURES)
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.min_slot_samples = min_slot_samples

    def _residuals(self, df):
        X = df[self.features].to_numpy(dtype=float)
        base = np.vstack([self.slot_median.get(int(sl), self.fallback[int(sl) // 24])
                          for sl in slot_of(df)])
        return X - base

    def fit(self, df):
        from sklearn.ensemble import IsolationForest
        slots = slot_of(df)
        weekend = df["is_weekend"].to_numpy(dtype=int)
        overall = df[self.features].median().to_numpy()
        self.fallback = {}
        for w in (0, 1):
            sub = df[weekend == w]
            self.fallback[w] = sub[self.features].median().to_numpy() if len(sub) else overall
        self.slot_median = {}
        for sl in np.unique(slots):
            sub = df[slots == sl]
            if len(sub) >= self.min_slot_samples:
                self.slot_median[int(sl)] = sub[self.features].median().to_numpy()
        self.model = IsolationForest(n_estimators=self.n_estimators, contamination=self.contamination,
                                     random_state=self.random_state, n_jobs=-1)
        self.model.fit(self._residuals(df))
        return self

    def decision_function(self, df):
        return self.model.decision_function(self._residuals(df))

    def predict(self, df):
        return self.model.predict(self._residuals(df))


def score_windows(model, df, cols):
    """Score d'anomalie (plus bas = plus anormal), quelle que soit la génération du modèle."""
    if getattr(model, "uses_dataframe", False):
        return model.decision_function(df)
    return model.decision_function(df[cols].values)


def model_feature_columns(model_dir, label, default):
    """Colonnes utilisées par un modèle donné (lues dans son training_summary.json) :
    permet de comparer des générations de modèles entraînées sur des features différentes."""
    try:
        with open(f"{model_dir}/training_summary.json", encoding="utf-8") as f:
            return json.load(f)[label]["feature_columns"]
    except (FileNotFoundError, KeyError, TypeError):
        return default


def load_state(path):
    """Charge la mémoire des destinations déjà vues : {"src|dst": premier instant vu (epoch)}."""
    if path and Path(path).exists():
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_state(path, state):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def _to_local_naive(epoch_series):
    return (pd.to_datetime(epoch_series, unit="s", utc=True)
            .dt.tz_convert(LAB_TZ).dt.tz_localize(None))


def build_features(df: pd.DataFrame, window: str, state: dict = None) -> pd.DataFrame:
    """
    Agrège les connexions par (IP source, fenêtre temporelle) et calcule :
      - n_conns, n_unique_dst, n_unique_ports : activité et diversité des destinations
      - total_orig_bytes / total_resp_bytes, upload_download_ratio : volumétrie
      - mean_duration / std_duration : durée des connexions
      - proto_*_ratio : répartition TCP / UDP / ICMP
      - mean_interval : intervalle moyen entre connexions DANS la fenêtre (périodicité
        locale ; vaut la durée de la fenêtre s'il n'y a pas deux connexions)
      - n_novel_dst : nombre de destinations dont la TOUTE PREMIERE observation pour
        cette IP tombe dans la fenêtre

      - hour_sin / hour_cos / is_weekend : contexte horaire (heure du jour en cycle, week-end),
        calculé en UTC à partir de l'horodatage, donc sans ambiguïté au changement d'heure.
        Les simulateurs du lab suivent une horloge UTC ; en production, remplacer par le
        fuseau du site (les horaires de travail suivent l'heure locale).

    Le trafic DHCP (UDP, port destination 67) est exclu de toutes les features : c'est de
    l'entretien de bail, périodique et sans lien avec les scénarios visés, qui provoquait des
    faux positifs systématiques à chaque renouvellement. Limite assumée : un abus de DHCP
    n'est pas observable avec ces features.

    `state` est la mémoire des destinations déjà vues ({"src|dst": premier instant vu}).
    Elle est mise à jour en place. Le calcul est rejouable sans effet de bord : on
    retient toujours le minimum entre l'instant mémorisé et celui observé, donc
    retraiter les mêmes connexions redonne les mêmes valeurs.
    """
    if state is None:
        state = {}

    df = df[~((df["proto"] == "udp") & (df["id.resp_p"] == 67))].copy()
    if len(df) == 0:
        return pd.DataFrame(columns=FEATURE_OUTPUT_COLUMNS)
    df["orig_bytes"] = df["orig_bytes"].fillna(0)
    df["resp_bytes"] = df["resp_bytes"].fillna(0)
    df["duration"] = df["duration"].fillna(0)
    df = df.sort_values(["id.orig_h", "ts"])
    df["window_start"] = df["ts_dt"].dt.floor(window)
    window_seconds = pd.Timedelta(window).total_seconds()
    df["window_epoch"] = (df["ts"] // window_seconds) * window_seconds
    keys = ["window_start", "id.orig_h"]
    grouped = df.groupby(keys)

    features = grouped.agg(
        n_conns=("uid", "count"),
        n_unique_dst=("id.resp_h", "nunique"),
        n_unique_ports=("id.resp_p", "nunique"),
        total_orig_bytes=("orig_bytes", "sum"),
        total_resp_bytes=("resp_bytes", "sum"),
        mean_duration=("duration", "mean"),
        std_duration=("duration", "std"),
        window_epoch=("window_epoch", "first"),
    )

    features["upload_download_ratio"] = (
        features["total_orig_bytes"] / (features["total_resp_bytes"] + 1)
    )

    proto_counts = grouped["proto"].value_counts().unstack(fill_value=0)
    for proto in ("tcp", "udp", "icmp"):
        if proto in proto_counts.columns:
            features[f"proto_{proto}_ratio"] = proto_counts[proto] / features["n_conns"]
        else:
            features[f"proto_{proto}_ratio"] = 0.0

    # Périodicité locale : écart entre connexions successives, à l'intérieur de la fenêtre
    df["_gap"] = df.groupby(keys)["ts"].diff()
    features["mean_interval"] = df.groupby(keys)["_gap"].mean().fillna(window_seconds)

    # Nouveauté : premier instant où chaque couple (source, destination) a été vu
    batch_first = df.groupby(["id.orig_h", "id.resp_h"])["ts"].min()
    for (src, dst), ts in batch_first.items():
        key = f"{src}|{dst}"
        state[key] = min(state.get(key, float("inf")), float(ts))
    pairs = pd.DataFrame(
        [(k.split("|")[0], v) for k, v in state.items()], columns=["id.orig_h", "first_seen"]
    )
    pairs["window_start"] = _to_local_naive(pairs["first_seen"]).dt.floor(window)
    novel = pairs.groupby(keys).size().rename("n_novel_dst")

    features = features.reset_index().merge(novel, how="left", on=keys)
    features["n_novel_dst"] = features["n_novel_dst"].fillna(0).astype(int)
    features = features.rename(columns={"id.orig_h": "src_ip"})

    hour = (features["window_epoch"] % 86400) / 3600.0
    features["hour_sin"] = np.sin(2 * np.pi * hour / 24)
    features["hour_cos"] = np.cos(2 * np.pi * hour / 24)
    weekday = ((features["window_epoch"] // 86400) + 3) % 7   # 01/01/1970 était un jeudi ; lundi = 0
    features["is_weekend"] = (weekday >= 5).astype(int)

    return features[FEATURE_OUTPUT_COLUMNS]


def main():
    parser = argparse.ArgumentParser(description="Feature engineering depuis conn.log Zeek")
    parser.add_argument("conn_log", help="Chemin vers conn.log")
    parser.add_argument("--lab-subnet", default="192.168.1.0/24",
                        help="Sous-réseau du lab à conserver (défaut: 192.168.1.0/24)")
    parser.add_argument("--window", default="5min",
                        help="Taille de la fenêtre d'agrégation (défaut: 5min, ex: 1min, 10min)")
    parser.add_argument("--csv-out", default="features.csv",
                        help="Fichier CSV de sortie (défaut: features.csv)")
    parser.add_argument("--state", default=None,
                        help="Fichier JSON de mémoire des destinations déjà vues "
                             "(lu puis mis à jour). Sans lui, la nouveauté est calculée "
                             "uniquement sur ce fichier.")
    args = parser.parse_args()

    print(f"Lecture de {args.conn_log} ...")
    df = read_zeek_log(args.conn_log)
    print(f"{len(df)} connexions brutes chargées.")

    df = filter_scope(df, args.lab_subnet)

    if len(df) == 0:
        print("Aucune connexion dans le périmètre après filtrage. Rien à faire.")
        return

    state = load_state(args.state)
    features = build_features(df, args.window, state)
    if args.state:
        save_state(args.state, state)
    print(f"\n{len(features)} lignes de features générées (par IP x fenêtre {args.window}).")
    print("\nAperçu :")
    print(features.head(15).to_string(index=False))

    features.to_csv(args.csv_out, index=False)
    print(f"\nExport CSV écrit : {args.csv_out}")


if __name__ == "__main__":
    main()
