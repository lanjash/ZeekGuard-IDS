#!/usr/bin/env python3
"""
Simulation de trafic réseau d'un lecteur biométrique / pointeuse.

Profil simulé :
- Requêtes HTTP très régulières vers un serveur central (ex: serveur RH/GLPI),
  imitant un "heartbeat" ou une synchronisation périodique
- Pics d'activité liés aux horaires de badgeage (le script simule des pics
  le matin, midi et soir en semaine — sinon un rythme de fond régulier)
- Comportement extrêmement stéréotypé : mêmes destination/port, requêtes courtes,
  intervalle très régulier — c'est le profil le plus "cyclique" des trois
"""

import socket
import time
import random
import datetime
import os

SERVER_HOST = os.environ.get("SERVER_HOST", "192.168.1.11")  # ex: votre VM GLPI
SERVER_PORT = int(os.environ.get("SERVER_PORT", "80"))

BASE_INTERVAL_S = 15  # heartbeat de base toutes les 15s, très régulier


def is_peak_hour():
    """Simule des pics d'activité aux heures de badgeage (semaine, 8h/12h/13h/18h)."""
    now = datetime.datetime.now()
    if now.weekday() >= 5:  # week-end : pas de pic
        return False
    peak_hours = {8, 12, 13, 18}
    return now.hour in peak_hours


def send_heartbeat():
    """Simule une requête HTTP courte (check-in / synchronisation)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((SERVER_HOST, SERVER_PORT))
        request = (
            b"GET /checkin?device=biometric01 HTTP/1.1\r\n"
            b"Host: " + SERVER_HOST.encode() + b"\r\n"
            b"Connection: close\r\n\r\n"
        )
        s.sendall(request)
        try:
            s.recv(4096)  # lire la réponse pour un échange TCP complet (visible dans Zeek)
        except OSError:
            pass
        s.close()
    except OSError:
        pass  # serveur injoignable, on continue le cycle


def main():
    print(f"[sim-biometric] Démarrage. Cible : {SERVER_HOST}:{SERVER_PORT}")
    while True:
        send_heartbeat()

        if is_peak_hour():
            # En heure de pointe : plusieurs badgeages rapprochés (simulés)
            burst = random.randint(2, 5)
            for _ in range(burst):
                time.sleep(random.uniform(1, 4))
                send_heartbeat()
            time.sleep(BASE_INTERVAL_S)
        else:
            # Hors heure de pointe : rythme de fond régulier
            time.sleep(BASE_INTERVAL_S + random.uniform(-2, 2))


if __name__ == "__main__":
    main()
