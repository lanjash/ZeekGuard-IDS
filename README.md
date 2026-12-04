# Détection d'intrusion non supervisée pour objets connectés

Zeek + Isolation Forest (saisonnier), règle de plage, détection rapide et création automatique de tickets GLPI, sur un laboratoire Proxmox.

## Contenu
- `src/` : détecteurs (`live_detect*.py`), extraction d'indicateurs (`feature_engineering.py`), entraînement, règle de plage, détection rapide, tickets GLPI, outils d'évaluation. Tous les modules sont dans le même dossier : ils s'importent entre eux.
- `dashboard/` : serveur et page du tableau de bord (lecture seule, sans dépendance).
- `scripts/` : campagnes d'attaques, déploiement.
- `config/` : paramètres (équipements, bornes de la règle de plage), exemple de crontab, modèle de `glpi.env`.
- `data/` : scénarios d'attaque déclarés et exclusions d'entraînement.
- `models_resumes/` : résumés d'entraînement des modèles (les modèles eux-mêmes ne sont pas versionnés).

## Limites connues
- Les chemins `/root/...` sont écrits en dur : les scripts supposent un déploiement dans `/root` sur la VM Zeek.
- Trafic simulé : la transposition à un parc réel demande un nouvel apprentissage.
- Aucun secret n'est versionné : voir `config/glpi.env.example`.

## À compléter
Auteur, licence, procédure d'installation détaillée, résultats.
