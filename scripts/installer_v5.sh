#!/bin/bash
ROOT=${ROOT:-/root}
LOCK=${LOCK:-/tmp/live_v5.lock}
NEWT="camera=-0.045,printer=-0.043,biometric=-0.048"
STAMP=$(date +%Y%m%d_%H%M%S)
die() { echo "ERREUR : $*" >&2; exit 1; }
cd "$ROOT" || die "dossier $ROOT introuvable"
[ -d models_v5 ] && [ -d models_v5_new ] || die "models_v5 ou models_v5_new manquant"
for t in biometric camera printer; do
  [ -s "models_v5_new/isoforest_$t.joblib" ] || die "modèle $t absent de models_v5_new"
done
[ "$(crontab -l | grep -c 'live_detect_v5.py')" = "1" ] || die "ligne de cron du détecteur v5 introuvable ou en double"
cp -a models_v5 "models_v5.bak-$STAMP" || die "sauvegarde des modèles impossible"
crontab -l > "crontab.bak-$STAMP" || die "sauvegarde du crontab impossible"
crontab -l | sed "/live_detect_v5.py/ s/--thresholds [^ ]*/--thresholds $NEWT/" > /tmp/cron.new.$STAMP
n=$(diff <(crontab -l) /tmp/cron.new.$STAMP | grep -c '^>')
[ "$n" = "1" ] || die "le changement toucherait $n ligne(s) du crontab (attendu : 1). Rien n'a été modifié."
echo "Nouvelle ligne du détecteur v5 :"; grep 'live_detect_v5.py' /tmp/cron.new.$STAMP
flock "$LOCK" sh -c "mv models_v5 models_v5.old-$STAMP && { mv models_v5_new models_v5 || mv models_v5.old-$STAMP models_v5; }" \
  || die "échange des modèles impossible"
[ -s models_v5/isoforest_camera.joblib ] || die "models_v5 est vide après l'échange : restaurer avec  mv models_v5.old-$STAMP models_v5"
crontab /tmp/cron.new.$STAMP || die "crontab non mis à jour (les modèles sont échangés) : seuils inchangés"
echo
echo "OK : modèles et seuils installés à $(date '+%Y-%m-%d %H:%M:%S')."
echo "Sauvegardes : models_v5.bak-$STAMP, models_v5.old-$STAMP, crontab.bak-$STAMP"
echo
echo "Retour arrière complet (une commande) :"
echo "  cd $ROOT && flock $LOCK sh -c 'mv models_v5 models_v5.rejete-$STAMP && mv models_v5.old-$STAMP models_v5' && crontab $ROOT/crontab.bak-$STAMP"
echo
echo "Contrôle dans 24 h :  python3 $ROOT/check_v5.py --since \"$(date '+%Y-%m-%d %H:%M:%S')\""
