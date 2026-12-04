#!/usr/bin/env python3
"""Génère /root/live_detect_v5.py à partir de /root/live_detect.py, SANS modifier ce dernier.

Le détecteur v5 est un deuxième détecteur, indépendant de l'ancien, pour les 15 équipements
(3 de référence + 12 clones). Différences avec live_detect.py :
  - DEVICES contient les 15 adresses ;
  - toutes les valeurs par défaut pointent vers des fichiers v5 (modèles, état, curseur, scores,
    alertes), pour qu'il ne puisse jamais écrire dans les fichiers de l'ancien détecteur ;
  - le fichier temporaire de lecture du conn.log est différent (sinon les deux détecteurs
    s'écraseraient mutuellement leur copie du journal) ;
  - les épisodes d'alertes sont regroupés par ADRESSE et non par type : sinon l'alerte d'un clone
    masquerait celle d'un autre clone du même type pendant 5 minutes.

Tant que models_v5/ n'existe pas, il ne note rien (il ignore les équipements sans modèle).

Usage :  cd /root && python3 make_live_v5.py [--force]
Au moindre doute (point de modification absent ou ambigu, syntaxe invalide), rien n'est écrit."""
import os
import sys

SRC = "/root/live_detect.py"
OUT = "/root/live_detect_v5.py"

if os.path.exists(OUT) and "--force" not in sys.argv:
    sys.exit(f"{OUT} existe déjà. Relancer avec --force pour le régénérer (vos modifications à la main seraient perdues).")

with open(SRC, encoding="utf-8") as f:
    txt = f.read()


def appliquer(texte, ancre, nouveau, nom):
    n = texte.count(ancre)
    if n != 1:
        sys.exit(f"ERREUR : point de modification « {nom} » trouvé {n} fois (attendu : 1). Rien n'a été écrit.")
    return texte.replace(ancre, nouveau)


txt = appliquer(
    txt,
    'DEVICES = {"192.168.1.16": "camera", "192.168.1.17": "printer", "192.168.1.18": "biometric"}',
    '''# v5 : 3 équipements de référence + 12 clones (même type = même modèle partagé)
DEVICES = {
    "192.168.1.16": "camera", "192.168.1.27": "camera", "192.168.1.28": "camera",
    "192.168.1.29": "camera", "192.168.1.31": "camera",
    "192.168.1.17": "printer", "192.168.1.24": "printer", "192.168.1.25": "printer",
    "192.168.1.26": "printer", "192.168.1.30": "printer",
    "192.168.1.18": "biometric", "192.168.1.32": "biometric", "192.168.1.33": "biometric",
    "192.168.1.34": "biometric", "192.168.1.35": "biometric",
}''', "DEVICES")

for ancien, nouveau, nom in [
    ('ap.add_argument("--model-dir", default="models_v4")', 'ap.add_argument("--model-dir", default="models_v5")', "dossier de modèles"),
    ('ap.add_argument("--state", default="dest_state_live.json")', 'ap.add_argument("--state", default="dest_state_live_v5.json")', "état"),
    ('ap.add_argument("--cursor", default="live_cursor_v2.json")', 'ap.add_argument("--cursor", default="live_cursor_v5.json")', "curseur"),
    ('ap.add_argument("--scores", default="live_scores_v2.csv")', 'ap.add_argument("--scores", default="live_scores_v5.csv")', "scores"),
    ('ap.add_argument("--alerts", default="alerts_live.log")', 'ap.add_argument("--alerts", default="alerts_live_v5.log")', "alertes"),
    ('"/tmp/conn_live_snapshot.log"', '"/tmp/conn_live_snapshot_v5.log"', "copie temporaire du conn.log"),
    ('alert = decide_alert(episodes, dev, T, sc, bool(g["below"].iloc[0]), args.gap, args.escalate)',
     'alert = decide_alert(episodes, ip, T, sc, bool(g["below"].iloc[0]), args.gap, args.escalate)', "épisodes par adresse"),
]:
    txt = appliquer(txt, ancien, nouveau, nom)

try:
    compile(txt, OUT, "exec")
except SyntaxError as e:
    sys.exit(f"ERREUR : le fichier généré est invalide ({e}). Rien n'a été écrit.")

with open(OUT, "w", encoding="utf-8") as f:
    f.write(txt)
print(f"OK : {OUT} écrit ({SRC} n'a pas été modifié).")
print("Ligne de cron à ajouter (détecteur parallèle, verrou distinct) :")
print("* * * * * cd /root && flock -n /tmp/live_v5.lock python3 live_detect_v5.py "
      "--thresholds camera=-0.05,printer=-0.05,biometric=-0.15 >> live_v5.log 2>&1")
