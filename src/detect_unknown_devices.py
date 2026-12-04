#!/usr/bin/env python3
"""
Détecte la présence d'équipements inconnus sur le réseau : toute IP source
qui communique mais n'appartient pas à la liste des équipements enregistrés.

Contrairement aux autres scénarios, ceci ne peut PAS passer par un modèle
Isolation Forest : par définition, aucun modèle n'a été entraîné pour un
équipement qui n'existait pas encore. La détection se fait donc par une
règle simple de type liste blanche (whitelist), complémentaire au ML.

Usage:
    python3 detect_unknown_devices.py conn.log --known-devices known_devices.csv
"""

import argparse
import sys

import pandas as pd

sys.path.insert(0, ".")
from read_zeek_logs import read_zeek_log
from feature_engineering import filter_scope


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("conn_log")
    parser.add_argument("--known-devices", required=True,
                        help="CSV avec au moins une colonne 'ip' listant les équipements connus")
    parser.add_argument("--lab-subnet", default="192.168.1.0/24")
    args = parser.parse_args()

    known = pd.read_csv(args.known_devices)
    known_ips = set(known["ip"].astype(str))
    print(f"{len(known_ips)} équipement(s) connu(s) : {sorted(known_ips)}\n")

    df = read_zeek_log(args.conn_log)
    df = filter_scope(df, args.lab_subnet)

    seen_ips = set(df["id.orig_h"].unique())
    unknown_ips = seen_ips - known_ips

    if not unknown_ips:
        print("Aucun équipement inconnu détecté. Tout le trafic provient d'IP enregistrées.")
        return

    print(f"🚨 {len(unknown_ips)} équipement(s) INCONNU(S) détecté(s) sur le réseau :\n")
    for ip in sorted(unknown_ips):
        sub = df[df["id.orig_h"] == ip]
        first_seen = sub["ts_dt"].min()
        last_seen = sub["ts_dt"].max()
        destinations = sub["id.resp_h"].unique()
        print(f"  - {ip} : première apparition {first_seen}, dernière {last_seen}, "
              f"{len(sub)} connexion(s), a contacté {list(destinations)}")


if __name__ == "__main__":
    main()
