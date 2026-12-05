#!/usr/bin/env python3
"""
Simulation de trafic réseau d'une imprimante réseau.

Profil simulé :
- Trafic très sporadique (silence la plupart du temps, contrairement à la caméra)
- Pics ponctuels de "tâches d'impression" vers un poste utilisateur simulé
  (port 9100 = RAW printing, ou 631 = IPP)
- Consultation occasionnelle de son interface web d'administration (443/80)
- Aucune régularité forte : les impressions sont déclenchées de façon aléatoire,
  comme un usage humain réel (contrairement à la caméra ou au lecteur biométrique)
"""

import socket
import time
import random
import os

CLIENT_HOST = os.environ.get("CLIENT_HOST", "192.168.1.10")  # poste utilisateur simulé
PRINT_PORT = int(os.environ.get("PRINT_PORT", "9100"))
ADMIN_PORT = 443

MIN_IDLE_S = 30    # silence minimum entre deux tâches d'impression
MAX_IDLE_S = 300   # silence maximum (5 min) — profil très irrégulier


def simulate_print_job():
    """Simule une connexion TCP courte avec envoi de données, comme un job d'impression."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((CLIENT_HOST, PRINT_PORT))
        job_size = random.randint(5_000, 200_000)  # taille de document variable
        s.sendall(bytes(random.randint(0, 255) for _ in range(min(job_size, 4096))))
        s.close()
        print(f"[sim-printer] Tâche d'impression envoyée ({job_size} octets simulés)")
    except OSError as e:
        print(f"[sim-printer] Cible d'impression injoignable : {e}")


def check_admin_interface():
    """Simule une brève vérification de l'interface web d'admin de l'imprimante."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((CLIENT_HOST, ADMIN_PORT))
        s.close()
    except OSError:
        pass


def main():
    print(f"[sim-printer] Démarrage. Cible : {CLIENT_HOST}:{PRINT_PORT}")
    while True:
        idle = random.uniform(MIN_IDLE_S, MAX_IDLE_S)
        time.sleep(idle)
        simulate_print_job()
        if random.random() < 0.1:  # 10% de chance de vérifier l'admin après une impression
            check_admin_interface()


if __name__ == "__main__":
    main()
