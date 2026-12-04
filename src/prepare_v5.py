#!/usr/bin/env python3
"""Prépare l'entraînement de la phase 2 (un modèle PARTAGÉ par type pour les 15 équipements).
Ne modifie aucun fichier existant : tout est écrit dans de nouveaux fichiers.

Produit :
  /root/train_isolation_forest_v5.py   copie de train_isolation_forest.py qui entraîne un modèle par
                                       TYPE (camera, printer, biometric) au lieu d'un modèle par adresse
  /root/features_training_v5.csv       jeu d'entraînement combiné :
                                         - les 3 équipements de référence sur la période de la phase 1
                                           (21 septembre 00:00 -> 1er octobre 11:30) ;
                                         - les 15 équipements depuis --clones-start (défaut : vendredi
                                           13 novembre 09:00, après l'arrivée des clones dans le miroir)
  /root/exclusions_v5.csv              attack_scenarios.csv + les périodes --gap (par ex. un redémarrage),
                                       pour 15 adresses. attack_scenarios.csv n'est JAMAIS modifié.

Usage :
  cd /root && python3 prepare_v5.py [--hist-every 3] [--end "AAAA-MM-JJ HH:MM:SS"] \\
                                   [--clones-start "..."] [--gap "DEBUT,FIN"]...
Exemple : python3 prepare_v5.py --gap "2026-11-14 11:00:00,2026-11-14 11:25:00"
"""
import argparse
import os
import sys

import pandas as pd

ROOT = "/root"
FEATURES = f"{ROOT}/features_v4.csv"
SCENARIOS = f"{ROOT}/attack_scenarios.csv"
TRAIN_SRC = f"{ROOT}/train_isolation_forest.py"
TRAIN_OUT = f"{ROOT}/train_isolation_forest_v5.py"
OUT_CSV = f"{ROOT}/features_training_v5.csv"
OUT_EXCL = f"{ROOT}/exclusions_v5.csv"

P1_START, P1_END = "2026-09-21 00:00:00", "2026-10-01 11:30:00"   # période saine de la phase 1

TYPES = {
    "192.168.1.16": "camera", "192.168.1.27": "camera", "192.168.1.28": "camera",
    "192.168.1.29": "camera", "192.168.1.31": "camera",
    "192.168.1.17": "printer", "192.168.1.24": "printer", "192.168.1.25": "printer",
    "192.168.1.26": "printer", "192.168.1.30": "printer",
    "192.168.1.18": "biometric", "192.168.1.32": "biometric", "192.168.1.33": "biometric",
    "192.168.1.34": "biometric", "192.168.1.35": "biometric",
}
REF = {"192.168.1.16", "192.168.1.17", "192.168.1.18"}

ap = argparse.ArgumentParser(description="Prépare l'entraînement de la phase 2")
ap.add_argument("--end", default=None, help="fin des données récentes (défaut : tout)")
ap.add_argument("--clones-start", default="2026-11-13 09:00:00", help="début des données récentes")
ap.add_argument("--hist-every", type=int, default=1, metavar="N",
                help="ne garde qu'une fenêtre sur N de l'historique de la phase 1 (rééquilibre : sinon les "
                     "3 équipements de référence pèsent plus de 75 %% du jeu d'entraînement)")
ap.add_argument("--gap", action="append", default=[], metavar="DEBUT,FIN",
                help="période à exclure pour les 15 équipements (redémarrage, intervention) ; répétable")
args = ap.parse_args()


def appliquer(texte, ancre, nouveau, nom):
    n = texte.count(ancre)
    if n != 1:
        sys.exit(f"ERREUR : point de modification « {nom} » trouvé {n} fois dans {TRAIN_SRC} "
                 f"(attendu : 1). Rien n'a été écrit.")
    return texte.replace(ancre, nouveau)


# ------------------------------------------------------------------ 1. script d'entraînement v5
with open(TRAIN_SRC, encoding="utf-8") as f:
    src = f.read()

src = appliquer(src, "def load_and_clean(path: str) -> pd.DataFrame:", '''# --- phase 2 : les 15 équipements, regroupés par TYPE (un modèle partagé par type) ---
DEVICE_LABELS.update({
    "192.168.1.27": "camera", "192.168.1.28": "camera", "192.168.1.29": "camera", "192.168.1.31": "camera",
    "192.168.1.24": "printer", "192.168.1.25": "printer", "192.168.1.26": "printer", "192.168.1.30": "printer",
    "192.168.1.32": "biometric", "192.168.1.33": "biometric", "192.168.1.34": "biometric", "192.168.1.35": "biometric",
})


def load_and_clean(path: str) -> pd.DataFrame:''', "adresses des clones")

src = appliquer(
    src, 'for ip, group in df.groupby("src_ip"):',
    'for ip, group in ((k, g.drop(columns="_type")) for k, g in '
    'df.assign(_type=df["src_ip"].map(DEVICE_LABELS)).dropna(subset=["_type"]).groupby("_type")):',
    "regroupement par type")

src = appliquer(src, '"src_ip": ip,', '"src_ip": ",".join(sorted(group["src_ip"].unique())),', "adresses du résumé")

try:
    compile(src, TRAIN_OUT, "exec")
except SyntaxError as e:
    sys.exit(f"ERREUR : le script généré est invalide ({e}). Rien n'a été écrit.")
with open(TRAIN_OUT, "w", encoding="utf-8") as f:
    f.write(src)
print(f"OK  {TRAIN_OUT} écrit ({TRAIN_SRC} n'a pas été modifié)")

# ------------------------------------------------------------------ 2. jeu d'entraînement combiné
d = pd.read_csv(FEATURES)
if "window_start" not in d.columns or "src_ip" not in d.columns:
    sys.exit("ERREUR : features_v4.csv n'a pas les colonnes window_start et src_ip.")
d["window_start"] = pd.to_datetime(d["window_start"])

hist = d[d["src_ip"].isin(REF) & (d["window_start"] >= P1_START) & (d["window_start"] <= P1_END)]
if args.hist_every > 1:
    hist = hist.sort_values(["src_ip", "window_start"])
    hist = hist[hist.groupby("src_ip").cumcount() % args.hist_every == 0]
rec = d[d["src_ip"].isin(TYPES) & (d["window_start"] >= args.clones_start)]
if args.end:
    rec = rec[rec["window_start"] <= args.end]
out = (pd.concat([hist, rec]).drop_duplicates(subset=["window_start", "src_ip"])
         .sort_values(["window_start", "src_ip"]))
out.to_csv(OUT_CSV, index=False)
print(f"OK  {OUT_CSV} écrit : {len(out)} lignes "
      f"(historique phase 1 : {len(hist)}, données récentes : {len(rec)})")
recap = (out.assign(type=out["src_ip"].map(TYPES))
            .assign(periode=lambda x: x["window_start"].map(lambda t: "phase 1" if t <= pd.Timestamp(P1_END) else "récent"))
            .groupby(["type", "periode"]).size().unstack(fill_value=0))
print(recap.to_string())
tot = out.assign(type=out["src_ip"].map(TYPES))
part = tot.groupby(["type", "src_ip"]).size().div(tot.groupby("type").size(), level="type").mul(100).round(1)
print("Part de chaque adresse dans le jeu d'entraînement (%) :")
print(part.to_string())

# ------------------------------------------------------------------ 3. exclusions
if os.path.exists(SCENARIOS):
    sc = pd.read_csv(SCENARIOS)
else:
    sc = pd.DataFrame(columns=["device", "src_ip", "attack_start", "attack_end", "scenario_name"])
rows = []
for g in args.gap:
    try:
        a, b = [x.strip() for x in g.split(",")]
        pd.Timestamp(a), pd.Timestamp(b)
    except ValueError:
        sys.exit(f"ERREUR : --gap « {g} » invalide (attendu : \"AAAA-MM-JJ HH:MM:SS,AAAA-MM-JJ HH:MM:SS\").")
    for ip, typ in TYPES.items():
        rows.append({"device": typ, "src_ip": ip, "attack_start": a, "attack_end": b,
                     "scenario_name": "hors_entrainement"})
excl = pd.concat([sc, pd.DataFrame(rows)], ignore_index=True) if rows else sc
excl.to_csv(OUT_EXCL, index=False)
print(f"OK  {OUT_EXCL} écrit : {len(sc)} attaques + {len(rows)} lignes de périodes exclues")

print("\nEntraînement (dans un dossier temporaire, puis échange) :")
print("  python3 train_isolation_forest_v5.py features_training_v5.csv --warmup-hours 0 \\")
print("      --exclude-scenarios exclusions_v5.csv --output-dir models_v5_tmp")
print("  rm -rf models_v5 && mv models_v5_tmp models_v5")
