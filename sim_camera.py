#!/usr/bin/env python3
"""
Simulation de trafic réseau d'une caméra IP.

Profil simulé :
- Flux "vidéo" quasi continu vers un serveur NVR (UDP, petits paquets réguliers,
  imite un flux RTSP/RTP en volumétrie constante)
- Requêtes DNS/NTP occasionnelles (comme un vrai équipement embarqué)
- Trafic très stéréotypé : mêmes destinations, mêmes ports, intervalles réguliers

Configuration via variables d'environnement ou en modifiant les constantes ci-dessous.
"""

import socket
import time
import random
import os

NVR_HOST = os.environ.get("NVR_HOST", "192.168.1.15")  # ex: votre PRTG ou un serveur dédié
NVR_PORT = int(os.environ.get("NVR_PORT", "5554"))       # port RTSP conventionnel
DNS_SERVER = os.environ.get("DNS_SERVER", "192.168.1.1")

FRAME_INTERVAL_S = 0.2    # ~5 "frames" par seconde, volumétrie basse pour un lab
FRAME_SIZE_BYTES = 1400   # taille typique d'un paquet vidéo
SOCKET_RENEW_S = 60       # renouvelle le socket (nouveau port source) toutes les 60s,
                          # pour que Zeek considère chaque tronçon comme une connexion
                          # terminée et l'écrive dans conn.log (sinon un flux UDP continu
                          # reste "ouvert" indéfiniment et n'apparaît jamais dans les logs)

sock_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def send_fake_frame():
    payload = bytes(random.randint(0, 255) for _ in range(FRAME_SIZE_BYTES))
    try:
        sock_udp.sendto(payload, (NVR_HOST, NVR_PORT))
    except OSError:
        pass  # cible injoignable, on continue la simulation


def renew_socket():
    """Ferme et recrée le socket pour changer de port source (force le flush Zeek)."""
    global sock_udp
    try:
        sock_udp.close()
    except OSError:
        pass
    sock_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def occasional_dns_lookup():
    """Simule une résolution DNS occasionnelle (mise à jour firmware, NTP, etc.)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        # Requête DNS minimaliste (ne nécessite pas de vraie résolution valide)
        query = bytes.fromhex(
            "0001010000010000000000000377777706676f6f676c6503636f6d0000010001"
        )
        s.sendto(query, (DNS_SERVER, 53))
        s.close()
    except OSError:
        pass


def main():
    print(f"[sim-camera] Démarrage. Flux vers {NVR_HOST}:{NVR_PORT}")
    tick = 0
    last_renew = time.time()
    while True:
        send_fake_frame()
        tick += 1
        # Toutes les ~300 frames (~60s), une requête DNS/NTP occasionnelle
        if tick % 300 == 0:
            occasional_dns_lookup()
        # Renouvellement périodique du socket (voir SOCKET_RENEW_S ci-dessus)
        if time.time() - last_renew >= SOCKET_RENEW_S:
            renew_socket()
            last_renew = time.time()
        time.sleep(FRAME_INTERVAL_S)


if __name__ == "__main__":
    main()
