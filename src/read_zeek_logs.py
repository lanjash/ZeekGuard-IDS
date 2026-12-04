#!/usr/bin/env python3
"""
Lecture et parsing des logs Zeek (format TSV avec header #fields).

Usage:
    python3 read_zeek_logs.py /opt/zeek/logs/current/conn.log
    python3 read_zeek_logs.py /opt/zeek/logs/current/dns.log --preview 20

Ce script sert de brique de base pour le pipeline de feature engineering :
il transforme un log Zeek brut (TSV) en DataFrame pandas exploitable,
avec les bons types de colonnes (timestamps, IP, ports, etc.).
"""

import sys
import gzip
import argparse
import pandas as pd
from pathlib import Path
from labtz import LAB_TZ


# Colonnes qui doivent être interprétées comme numériques
NUMERIC_FIELDS = {
    "ts", "duration", "orig_bytes", "resp_bytes", "missed_bytes",
    "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "id.orig_p", "id.resp_p", "qtype", "rcode", "TTLs",
}

# Colonnes qui doivent être interprétées comme des timestamps epoch
TIME_FIELDS = {"ts"}


def read_zeek_log(path: str) -> pd.DataFrame:
    """
    Parse un fichier de log Zeek au format TSV avec header #fields/#types.
    Gère les valeurs manquantes Zeek ('-') en les convertissant en NaN.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Fichier introuvable : {path}")

    fields = None
    types = None
    rows = []

    # Les archives horaires de Zeek sont compressées (.log.gz) : lecture transparente
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#types"):
                types = line.split("\t")[1:]
            elif line.startswith("#"):
                continue  # autres lignes de commentaire Zeek (#separator, #close, etc.)
            else:
                if line.strip() == "":
                    continue
                rows.append(line.split("\t"))

    if fields is None:
        raise ValueError(f"Impossible de trouver la ligne #fields dans {path}")

    df = pd.DataFrame(rows, columns=fields)

    # Zeek utilise '-' pour représenter une valeur absente/manquante
    df = df.replace("-", pd.NA)

    # Conversion des colonnes numériques connues
    for col in df.columns:
        if col in NUMERIC_FIELDS:
            df[col] = pd.to_numeric(df[col], errors="coerce")

    # Conversion du timestamp Zeek (epoch en secondes, float, référence UTC) en datetime lisible.
    # On convertit explicitement vers le fuseau local de la machine pour éviter toute confusion
    # entre l'heure système (ex: CEST) et l'heure UTC affichée par défaut.
    for col in TIME_FIELDS:
        if col in df.columns:
            df[f"{col}_dt"] = (
                pd.to_datetime(df[col], unit="s", errors="coerce", utc=True)
                .dt.tz_convert(LAB_TZ)
                .dt.tz_localize(None)
            )

    return df


def summarize(df: pd.DataFrame, log_type: str) -> None:
    """Affiche un résumé rapide du DataFrame chargé."""
    print(f"\n=== Résumé : {log_type} ===")
    print(f"Nombre de lignes : {len(df)}")
    print(f"Colonnes disponibles : {list(df.columns)}")

    if "id.orig_h" in df.columns:
        print(f"\nTop 5 IP sources (id.orig_h) :")
        print(df["id.orig_h"].value_counts().head(5).to_string())

    if "id.resp_h" in df.columns:
        print(f"\nTop 5 IP destinations (id.resp_h) :")
        print(df["id.resp_h"].value_counts().head(5).to_string())

    if "proto" in df.columns:
        print(f"\nRépartition par protocole :")
        print(df["proto"].value_counts().to_string())

    if "ts_dt" in df.columns and len(df) > 0:
        print(f"\nPlage temporelle : {df['ts_dt'].min()} -> {df['ts_dt'].max()}")


def main():
    parser = argparse.ArgumentParser(description="Lecteur de logs Zeek (TSV)")
    parser.add_argument("log_path", help="Chemin vers le fichier de log Zeek (ex: conn.log)")
    parser.add_argument("--preview", type=int, default=10,
                        help="Nombre de lignes à afficher en aperçu (défaut: 10)")
    parser.add_argument("--csv-out", type=str, default=None,
                        help="Chemin optionnel pour exporter le résultat en CSV")
    args = parser.parse_args()

    log_type = Path(args.log_path).stem  # ex: 'conn' depuis 'conn.log'

    df = read_zeek_log(args.log_path)
    summarize(df, log_type)

    print(f"\n=== Aperçu des {args.preview} dernières lignes ===")
    preview_cols = [c for c in df.columns if not c.endswith("_dt")]
    print(df[preview_cols].tail(args.preview).to_string(index=False))

    if args.csv_out:
        df.to_csv(args.csv_out, index=False)
        print(f"\nExport CSV écrit : {args.csv_out}")


if __name__ == "__main__":
    main()
