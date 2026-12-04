"""Fuseau horaire UNIQUE du lab (affichage des fenêtres, fichiers d'attaques, seuils de période).
Les calculs internes (epoch, heure UTC des features horaires) n'en dépendent pas.
Pour rejouer d'anciennes données en heure de Paris : export LAB_TZ=Europe/Paris"""
import os
LAB_TZ = os.environ.get("LAB_TZ", "Indian/Antananarivo")
