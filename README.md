# ZeekGuard-IDS

> Détection d'intrusion **non supervisée** pour objets connectés : Zeek + Isolation Forest saisonnier, complétés par une règle de plage, une détection rapide et la création automatique de tickets GLPI.

Projet de fin d'études, Master 2 Cybersécurité et Objets connectés (ENI, Antananarivo). Ce dépôt sert à **reprendre le travail** : il décrit l'état du projet, ce qui a été mesuré, ce qui a échoué et ce qu'il reste à faire.

- **Dernière mise à jour de ce document : 26 novembre 2026.**
- Les valeurs entre crochets `[à compléter]` ne sont pas connues du dépôt et doivent être renseignées.

---

## 1. Objectif

Surveiller le comportement réseau d'équipements IoT (caméras IP, imprimantes réseau, lecteurs biométriques) **sans disposer d'attaques étiquetées** : le système apprend le comportement normal de chaque type d'équipement et signale tout écart, puis ouvre un ticket dans l'outil de gestion (GLPI).

Contraintes de départ : apprentissage sur le trafic normal seul, ressources limitées (une machine virtuelle), alertes compréhensibles par un administrateur, aucune dégradation des équipements surveillés.

## 2. État du projet (26 novembre 2026)

| Élément | État |
|---|---|
| Phase 1 : 3 équipements simulés (détecteur d'origine, `models_v4`) | Terminée, validée |
| Phase 2 : 15 équipements simulés, détecteur parallèle v5 (modèle partagé par type) | En service **en parallèle**, sans tickets ni tableau de bord. Modèles du 14 novembre conservés |
| Règle de plage (volume) | En service sur les 3 équipements d'origine |
| Détection rapide (fenêtre de 60 s) | En service en observation, **délai non mesuré** |
| Tickets GLPI automatiques | En service sur les 3 équipements d'origine |
| Tableau de bord (port 8080) | Nouvelle version déployée |
| Réentraînement sur fenêtres glissantes | Essayé, **non adopté** (voir section 7) |

## 3. Architecture

```
Équipements simulés (conteneurs LXC, Proxmox)
        │  trafic
        ▼
Miroir de port (tc mirred)  ──►  VM Zeek  ──►  conn.log
                                                  │
              ┌───────────────────────────────────┼───────────────────────────┐
              ▼                                   ▼                           ▼
   live_detect(_v5).py                      range_rule.py                 fast_rule.py
   (fenêtre 5 min, pas 1 min,               (bornes figées ×3,            (fenêtre 60 s,
    Isolation Forest saisonnier)             fenêtre 5 min)                mêmes bornes)
              │                                   │                           │
              ▼                                   ▼                           ▼
     alerts_live*.log                     alerts_range.log             alerts_fast.log
              └───────────────┬───────────────────┴───────────────────────────┘
                              ▼
                      glpi_tickets.py  ──►  API REST GLPI (OAuth2)  ──►  un ticket par épisode
                              
        Tableau de bord : dashboard_server.py (lecture des journaux, port 8080)
```

Machines du laboratoire : hôte Proxmox `pve-test-03`, pare-feu pfSense, VM Zeek, GLPI en conteneur Docker (CT 102, `192.168.1.11`, GLPI 11.0.8, API v2.3), VM de développement `192.168.1.10`.

## 4. Composants

| Composant | Rôle | Fichiers |
|---|---|---|
| Extraction d'indicateurs | 13 indicateurs par équipement et par fenêtre, filtres (périmètre du laboratoire, connexions valides) | `src/feature_engineering.py`, `src/read_zeek_logs.py`, `src/labtz.py`, `src/collect_features.py` |
| Détecteur d'origine | Notation chaque minute, alertes regroupées en épisodes | `src/live_detect.py` |
| Détecteur v5 | Même principe, 15 équipements, modèles partagés par type, sorties séparées | `src/live_detect_v5.py`, `src/make_live_v5.py` |
| Entraînement | Un Isolation Forest saisonnier par type | `src/train_isolation_forest.py`, `src/train_isolation_forest_v5.py`, `src/prepare_v5.py`, `src/preparer_glissant_v5.py` |
| Règle de plage | Alerte si un indicateur de volume dépasse 3 fois la plage normale (p99,5) | `src/range_rule.py`, `config/range_bounds.json` |
| Détection rapide | Mêmes bornes sur une fenêtre glissante de 60 s lue dans le `conn.log` courant | `src/fast_rule.py` |
| Tickets GLPI | Un ticket par épisode, file d'attente si GLPI injoignable | `src/glpi_tickets.py`, `config/glpi.env.example` |
| Tableau de bord | Vue d'ensemble, équipements, alertes avec détail du trafic, tests, santé | `dashboard/dashboard_server.py`, `dashboard/dashboard.html` |
| Évaluation | Backtests, comparaisons de modèles, mesure du taux de fausses alertes | `src/comparer_*.py`, `src/rescorer_direct_v5.py`, `src/attaques_glissant_v5.py`, `src/pics_recents.py`, `src/check_v5.py`, `src/backtest_regle.py`, `src/evaluate_detection.py` |
| Campagnes d'attaques | Quatre scénarios rejoués : balayage, exfiltration, C2, mouvement latéral | `scripts/run_scenarios.sh` (à lancer sur l'hôte Proxmox) |
| Exploitation | Déploiement du tableau de bord, installation de modèles | `scripts/deploy_dashboard.sh`, `scripts/installer_v5.sh` |

## 5. Le module d'IA

- **Modèle** : `SeasonalIsolationForest` (défini dans `src/feature_engineering.py`), un Isolation Forest qui travaille sur les écarts au **profil horaire**. Un modèle par type d'équipement, `contamination = 0,05`.
- **Entrées** : 13 indicateurs (connexions, destinations et ports distincts, octets envoyés et reçus, durée moyenne et écart-type, ratio envoi/réception, parts TCP/UDP/ICMP, intervalle moyen, destinations nouvelles), plus des variables de temps.
- **Fenêtrage** : 5 minutes glissantes, pas d'une minute, délai de grâce de 90 s (Zeek écrit une connexion à sa fin, avec l'heure de son début).
- **Seuils** (modèles de la démonstration) : caméra −0,05, imprimante −0,05, biométrique −0,15. Les seuils dépendent du modèle : on ne les transpose jamais d'un modèle à l'autre.
- **Entraînement** : trafic normal uniquement, attaques déclarées et périodes perturbées exclues (`data/attack_scenarios.csv`, `data/exclusions_v5.csv`).

## 6. Résultats mesurés

**Phase 1** (3 équipements, tableau de bord du 31 octobre 2026) : 12 attaques sur 12 détectées en direct, délai de détection de 3 min 01 s, 17 fausses alertes en 40,5 h sans attaque, 20 attaques sur 20 détectées parmi celles non utilisées pour fixer les seuils. *À revérifier à la source avant publication.*

**Règle de plage** (sur l'historique, facteur ×3) :

| Mesure | Résultat |
|---|---|
| Attaques détectées dès la 1re fenêtre | 13 sur 17 (balayages, exfiltrations, mouvements latéraux) |
| Fausses alertes inexpliquées | 0 sur 67 735 fenêtres normales |
| C2 du biométrique | 0 sur 4 (c'est le modèle qui le détecte) |

Limite : les bornes sont calculées sur l'historique qui sert aussi à les tester.

**Phase 2** (24 novembre) : sur 15 équipements, 14 sont sous 1,5 % de fenêtres sous le seuil ; la caméra `.29` reste à environ 21 %.

**Fenêtres glissantes du temps réel, 21 au 26 novembre** (mesure faite comme le détecteur travaille réellement) :

| Mesure | Résultat |
|---|---|
| Modèles v5 en service, seuils réels | environ 30 à 33 épisodes par jour pour 15 équipements, dont environ 21 pour la seule caméra `.29` |
| Détection des attaques des 3 équipements d'origine (ancien modèle, seuil à 0,1 % ou 0,3 %) | 17 sur 18 |
| Modèle réentraîné sur fenêtres glissantes | plus d'alertes (85 à 142 épisodes par jour selon le calibrage) et balayages perdus à faible taux : **non adopté** |

## 7. Enseignements à ne pas perdre

1. **Évaluer comme on détecte.** Le détecteur note une fenêtre **chaque minute** ; les modèles ont été entraînés sur des fenêtres **alignées sur 5 minutes**. Une comparaison faite sur des fenêtres alignées a donné des conclusions fausses, dans les deux sens (elle a fait croire à un meilleur modèle, puis à un C2 non détecté). Toute évaluation doit utiliser les fenêtres glissantes du temps réel.
2. **Un test de seuil doit séparer semaine et week-end.** Les pointes de trafic des biométriques n'existent qu'en semaine ; calibrer sur un début de période calme donne des seuils trop serrés.
3. **À taux de fausses alertes égal, comparer des charges d'alertes réalistes.** Une cible de 1 % de fenêtres donne 100 à 140 épisodes par jour pour 15 équipements : c'est trois à quatre fois la charge acceptée aujourd'hui.
4. **Une règle de plage complète le modèle** : le modèle saisit mal les balayages dont le score sature près du seuil, la règle ne voit pas les attaques discrètes (C2).
5. **Le délai de détection vient surtout du délai de grâce** (90 s) et de la fenêtre ; la détection rapide ne concerne que les attaques volumétriques.
6. **Ne jamais déplacer les fichiers de production** de la VM Zeek : les cron et les scripts utilisent des chemins `/root` en dur.
7. **Toujours sauvegarder avant de remplacer** un fichier en service (sauvegarde datée, retour arrière écrit à l'avance).

## 8. Démarrage

Prérequis : Zeek avec miroir de trafic, Python 3 (`pandas`, `numpy`, `scikit-learn`, `joblib`), `cron`, `flock`.

```bash
# 1. Déposer le code dans /root de la VM Zeek (chemins écrits en dur), puis :
crontab -l            # voir config/crontab.exemple pour les tâches planifiées

# 2. GLPI (facultatif) : activer l'API REST, créer un client OAuth2 (scope api, grant Password),
#    copier config/glpi.env.example en /root/glpi.env, le remplir, puis chmod 600.

# 3. Tableau de bord
python3 dashboard/dashboard_server.py --host 0.0.0.0 --port 8080

# 4. Rejouer des attaques (sur l'hôte Proxmox, pas sur la VM Zeek)
bash scripts/run_scenarios.sh 1 15
```

Entraîner un nouveau jeu de modèles **sans toucher à ceux en service** :

```bash
python3 src/pics_recents.py --end "AAAA-MM-JJ HH:MM:SS" --ecrire   # repère les périodes à exclure
bash /root/prepare_v5_commande.sh
python3 src/train_isolation_forest_v5.py features_training_v5.csv --warmup-hours 0 \
        --exclude-scenarios exclusions_v5.csv --output-dir models_v5_new
```

> **Attention** : `prepare_v5.py` affiche à la fin deux lignes (`rm -rf models_v5 && mv models_v5_tmp models_v5`) qui **remplacent les modèles en service**. Ne les lancer que volontairement, après sauvegarde.

Mesurer avant d'installer : `src/rescorer_direct_v5.py` (fausses alertes sur fenêtres glissantes), `src/attaques_glissant_v5.py` (attaques à taux égal), `src/check_v5.py` (suivi sur 24 h).

## 9. Structure du dépôt

```
src/              code Python (à plat : les modules s'importent entre eux)
dashboard/        serveur et page du tableau de bord
scripts/          campagnes d'attaques, déploiement, installation
config/           équipements, bornes de la règle de plage, exemple de crontab, modèle de glpi.env
data/             scénarios d'attaque déclarés, exclusions d'entraînement
models_resumes/   résumés d'entraînement (les modèles .joblib ne sont pas versionnés)
docs/             notes, résumés des conversations de travail, chapitres du mémoire
```

## 10. Feuille de route

Par ordre d'utilité :

1. **Caméra `.29`** : environ deux tiers des alertes du v5. Piste : seuil propre à l'équipement (le détecteur lit aujourd'hui ses seuils par type, à vérifier dans `live_detect_v5.py`).
2. **Étendre la règle de plage aux 12 clones** (même méthode de calibrage que pour les originaux).
3. **Attaques de validation sur les clones** (un scénario par type), avec un journal séparé de `attack_scenarios.csv`. Les outils (`nmap`, `nc`, `curl`) sont présents sur les bons conteneurs.
4. **Décider du rôle du v5** : s'il doit alimenter tickets et tableau de bord, régler les seuils par équipement et valider la détection sur les clones.
5. **Mesurer** le délai réel de la détection rapide et de la création du ticket.
6. **Réentraînement** : refaire l'essai sur fenêtres glissantes avec un calibrage fixé sur une charge d'alertes acceptable et un découpage semaine / week-end.
7. **Qualification des alertes** (fausse / vraie) comme source de réapprentissage.
8. **Qualité du dépôt** : fichier de configuration à la place des chemins `/root` en dur, tests automatiques, `requirements.txt`.
9. **Trafic réel** : valider sur un parc non simulé (le trafic simulé est très régulier).

## 11. Journal des décisions

| Date | Décision |
|---|---|
| 2026-09-21 → 2026-10-01 | Période saine de référence de la phase 1 |
| 2026-10-31 | Test final de la phase 1 |
| 2026-11-13 / 14 | Extension à 15 simulateurs, modèles v5 (partagés par type) installés le 14 novembre à 12:19 |
| 2026-11-14 | Tickets GLPI automatiques et règle de plage ×3 en service sur les 3 équipements d'origine |
| 2026-11-16 | Détection rapide (fenêtre de 60 s) en observation |
| 2026-11-18 | Nouveau tableau de bord déployé, avec sauvegarde |
| 2026-11-24 | Contrôle des 12 clones : conteneurs, démarrage automatique, IP et MAC distinctes, visibilité par Zeek |
| 2026-11-26 | Nouveau modèle installé puis **retiré** (plus d'alertes en direct) ; décision d'arrêter les essais sur le v5 |

## 12. Sécurité

- Aucun secret dans le dépôt : `glpi.env` est ignoré (`.gitignore`), un exemple vide est fourni.
- Le tableau de bord n'a **aucune authentification** : réseau du laboratoire uniquement.
- Les identifiants GLPI sont stockés en clair dans un fichier réservé à l'administrateur : acceptable en laboratoire, à remplacer par un coffre de secrets en production.

## 13. Hors dépôt

Scripts de l'hôte Proxmox non encore versionnés : création des simulateurs, miroir de trafic (`setup-zeek-mirror.sh`, `mirror_watchdog.sh`), variation du trafic (`varier_trafic.sh`), vérifications (`verifier_ip.sh`, `verif_clones_hote.sh`). À ajouter dans `scripts/`.
Données volumineuses (`features*.csv`, `live_scores*.csv`, journaux Zeek) et modèles `.joblib` : conservés sur la VM.
