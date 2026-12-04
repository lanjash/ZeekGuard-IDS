#!/bin/bash
ROOT=${ROOT:-/root}; REPO=$ROOT/ids-projet; ARCH=$ROOT/archive_sauvegardes
cd "$ROOT" || exit 1

cls() {
  case "$1" in
    *.bak*|*bak-*|*.avant-*|*.rejete-*|*sauvegarde*|backup*|bcpk|tz_patch*|dash_new|dash_test|*_decale*|*.old-*|v4_scripts.tgz|zeek_lock_corrompu*) echo sauvegarde ;;
    *.log|*.csv|*.tgz|*.txt|*.json|models*|resultats_labo*|archives_*|__pycache__) echo donnees ;;
    *) echo autre ;;
  esac
}

if [ "$1" = "depot" ]; then
  [ -e "$REPO" ] && { echo "ERREUR : $REPO existe déjà, rien n'a été fait."; exit 1; }
  mkdir -p "$REPO"/{src,scripts,dashboard,config,data,docs,models_resumes}
  COPIED=(); ABS=()
  put() { local dest=$1 f; shift; for f in "$@"; do if [ -f "$f" ]; then cp -p "$f" "$REPO/$dest/"; COPIED+=("$f"); else ABS+=("$f"); fi; done; }
  put src live_detect.py live_detect_v5.py make_live_v5.py feature_engineering.py read_zeek_logs.py labtz.py collect_features.py \
      detect_unknown_devices.py range_rule.py fast_rule.py glpi_tickets.py train_isolation_forest.py train_isolation_forest_v5.py \
      prepare_v5.py preparer_glissant_v5.py check_dataset.py evaluate_detection.py test_attack_detection.py score_campagne.py \
      measure_fpr.py fpr_final.py live_tradeoff.py inspect_anomalies.py comparer_attaques_v5.py comparer_modeles_v5.py \
      comparer_seuils_v5.py rescorer_direct_v5.py attaques_glissant_v5.py pics_recents.py check_v5.py backtest_regle.py
  put scripts run_scenarios.sh deploy_dashboard.sh installer_v5.sh organiser_projet.sh
  put dashboard dashboard_server.py dashboard.html
  put config devices_config.json known_devices.csv range_bounds.json
  put data attack_scenarios.csv exclusions_v5.csv attack_log_campagne_paris.csv
  for m in models_v4 models_v5; do
    [ -f "$m/training_summary.json" ] && { cp -p "$m/training_summary.json" "$REPO/models_resumes/training_summary_$m.json"; COPIED+=("$m"); }
  done
  crontab -l > "$REPO/config/crontab.exemple" 2>/dev/null
  cat > "$REPO/config/glpi.env.example" <<'EOT'
# Copier en glpi.env (chmod 600) et remplir. NE JAMAIS versionner le vrai fichier.
GLPI_URL=http://192.168.1.11
CLIENT_ID=
CLIENT_SECRET=
GLPI_USER=
GLPI_PASSWORD=
EOT
  cat > "$REPO/.gitignore" <<'EOT'
__pycache__/
*.pyc
*.log
*.joblib
*.tgz
*.bak*
*bak-*
glpi.env
*state*.json
*cursor*.json
live_scores*.csv
features*.csv
conn*.log
EOT
  cat > "$REPO/README.md" <<'EOT'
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
EOT
  echo "=== Copiés : ${#COPIED[@]} éléments dans $REPO"
  [ ${#ABS[@]} -gt 0 ] && echo "=== Absents de $ROOT (ignorés) : ${ABS[*]}"
  echo; echo "=== Éléments de $ROOT NON copiés, classés (rien n'a été déplacé) :"
  for g in sauvegarde donnees autre; do
    echo "--- $g :"
    for f in $(ls -A "$ROOT"); do
      [ "$f" = "ids-projet" ] && continue
      printf '%s\n' "${COPIED[@]}" | grep -qx -- "$f" && continue
      [ "$(cls "$f")" = "$g" ] && echo "   $f"
    done
  done
  echo; echo "=== Contrôle des secrets (mots sensibles dans le dépôt, à relire) :"
  grep -rniE "password|passwd|secret|token" "$REPO" 2>/dev/null | grep -v "glpi.env.example" | cut -c1-150 | head -25
  if command -v git > /dev/null; then
    ( cd "$REPO" && { git init -q -b main 2>/dev/null || git init -q; } && git add -A && echo && echo "=== git : dépôt initialisé, fichiers prêts (aucun commit fait) :" && git status --short | wc -l | sed 's/$/ fichiers/' )
  fi
  exit 0
fi

if [ "$1" = "archive" ]; then
  EXEC=0; [ "$2" = "--executer" ] && EXEC=1
  declare -A CAND
  for f in $(ls -A "$ROOT"); do [ "$f" = "ids-projet" ] || [ "$f" = "archive_sauvegardes" ] || [ "$f" = "restaurer_archive.sh" ] && continue; [ "$(cls "$f")" = "sauvegarde" ] && CAND[$f]=1; done
  CRON=$(crontab -l 2>/dev/null)
  [ $EXEC = 1 ] && { mkdir -p "$ARCH"; : > "$ROOT/restaurer_archive.sh"; echo "#!/bin/bash" >> "$ROOT/restaurer_archive.sh"; }
  n=0; skip=0
  for f in $(printf '%s\n' "${!CAND[@]}" | sort); do
    why=""
    if printf '%s' "$CRON" | grep -qF -- "$f"; then why="cité dans le crontab"; fi
    if [ -z "$why" ]; then
      for m in $(grep -lF -- "$f" "$ROOT"/*.py "$ROOT"/*.sh "$ROOT"/*.html 2>/dev/null); do
        b=$(basename "$m"); [ -n "${CAND[$b]:-}" ] || [ "$b" = "organiser_projet.sh" ] || { why="cité dans $b"; break; }
      done
    fi
    if [ -z "$why" ] && [ -d "$ROOT/$f" ]; then
      for p in /proc/[0-9]*; do c=$(readlink "$p/cwd" 2>/dev/null); case "$c" in "$ROOT/$f"|"$ROOT/$f"/*) why="dossier utilisé par le processus ${p#/proc/}";; esac; done
    fi
    if [ -n "$why" ]; then echo "LAISSÉ EN PLACE  $f  ($why)"; skip=$((skip+1)); continue; fi
    if [ $EXEC = 1 ]; then mv -n "$ROOT/$f" "$ARCH/$f" && echo "mv \"$ARCH/$f\" \"$ROOT/$f\"" >> "$ROOT/restaurer_archive.sh" && echo "RANGÉ  $f"
    else echo "SERAIT RANGÉ  $f"; fi
    n=$((n+1))
  done
  echo; echo "$n élément(s) $([ $EXEC = 1 ] && echo rangés || echo à ranger) dans $ARCH ; $skip laissé(s) en place."
  [ $EXEC = 1 ] && echo "Retour arrière : bash $ROOT/restaurer_archive.sh" || echo "Simulation seulement. Pour ranger vraiment : bash $0 archive --executer"
  exit 0
fi
echo "Usage : bash organiser_projet.sh depot | archive [--executer]"; exit 1
