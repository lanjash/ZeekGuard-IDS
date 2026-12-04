#!/bin/bash
# deploy_dashboard.sh : remplace le tableau de bord EN SERVICE par la version testée sur le port 8082.
#
#   1. vérifie les nouveaux fichiers (dossier de test) ;
#   2. sauvegarde les fichiers actuels dans un dossier daté (jamais écrasé) ;
#   3. retrouve tout seul le serveur en service (celui qui n'est pas le serveur de test) ;
#   4. copie les nouveaux fichiers, redémarre avec la MÊME commande, vérifie ;
#   5. en cas d'échec, restaure la sauvegarde et redémarre l'ancienne version.
#
# Usage : bash deploy_dashboard.sh          (sur la VM Zeek, en root)
# Variables facultatives : TEST_DIR (défaut /root/dash_test), TEST_PORT (défaut 8082)

TEST_DIR=${TEST_DIR:-/root/dash_test}
TEST_PORT=${TEST_PORT:-8082}
STAMP=$(date +%Y%m%d_%H%M%S)

die() { echo "ERREUR : $*" >&2; exit 1; }

# --- 1. Nouveaux fichiers ---
for f in dashboard.html dashboard_server.py; do
  [ -s "$TEST_DIR/$f" ] || die "$TEST_DIR/$f introuvable ou vide"
done
python3 -m py_compile "$TEST_DIR/dashboard_server.py" || die "le nouveau serveur ne se compile pas"
rm -rf "$TEST_DIR/__pycache__"
grep -q "api/alert" "$TEST_DIR/dashboard_server.py" || die "le serveur de test ne contient pas le détail d'alerte : mauvais fichier ?"

# --- 3. Serveur en service : processus dashboard_server.py qui n'est pas celui de test ---
CANDS=()
is_server_proc() {   # vrai si le processus est python lançant dashboard_server.py (hors serveur de test)
  local pid=$1 a first="" found=0 test=0
  local -a av
  mapfile -d '' av < /proc/$pid/cmdline 2>/dev/null || return 1
  [ ${#av[@]} -gt 0 ] || return 1
  first=$(basename "${av[0]}")
  case "$first" in python*) ;; *) return 1 ;; esac
  for a in "${av[@]:1}"; do
    case "$a" in *dashboard_server.py) found=1 ;; esac
    case "$a" in "--port=$TEST_PORT") test=1 ;; esac
  done
  for i in "${!av[@]}"; do [ "${av[$i]}" = "--port" ] && [ "${av[$((i+1))]}" = "$TEST_PORT" ] && test=1; done
  [ $found -eq 1 ] && [ $test -eq 0 ]
}
for pid in $(pgrep -f "dashboard_server.py"); do
  is_server_proc "$pid" && CANDS+=("$pid")
done
[ ${#CANDS[@]} -eq 1 ] || die "je trouve ${#CANDS[@]} serveur(s) en service (${CANDS[*]}) au lieu d'un seul : je m'arrête sans rien modifier. Colle-moi : ps -eo pid,cmd | grep dashboard_server | grep -v grep"
PID=${CANDS[0]}
CWD=$(readlink -f /proc/$PID/cwd)
mapfile -d '' ARGS < /proc/$PID/cmdline
SCRIPT=""
for a in "${ARGS[@]}"; do case "$a" in *dashboard_server.py) SCRIPT=$a ;; esac; done
case "$SCRIPT" in /*) ;; *) SCRIPT="$CWD/$SCRIPT" ;; esac
LIVE_DIR=$(dirname "$(readlink -f "$SCRIPT")")
PORT=8080
for i in "${!ARGS[@]}"; do
  case "${ARGS[$i]}" in
    --port) PORT=${ARGS[$((i+1))]} ;;
    --port=*) PORT=${ARGS[$i]#--port=} ;;
  esac
done
echo "Serveur en service : PID $PID, port $PORT, dossier $LIVE_DIR"
echo "Commande : ${ARGS[*]}"
[ "$LIVE_DIR" != "$(readlink -f "$TEST_DIR")" ] || die "le serveur en service tourne dans le dossier de test : situation inattendue"

# --- 2. Sauvegarde datée ---
BK="$LIVE_DIR/backup_dashboard_$STAMP"
mkdir "$BK" || die "impossible de créer $BK"
for f in dashboard.html dashboard_server.py dashboard_state.json devices_config.json; do
  [ -f "$LIVE_DIR/$f" ] && cp -a "$LIVE_DIR/$f" "$BK/"
done
[ -f /root/dashboard_state.json ] && cp -a /root/dashboard_state.json "$BK/dashboard_state.root.json"
echo "Sauvegarde : $BK"
ls "$BK"

start_server() {   # relance avec la commande d'origine, dans le dossier d'origine, détaché du terminal
  ( cd "$CWD" && exec setsid nohup "${ARGS[@]}" ) >> "$LIVE_DIR/dashboard_$PORT.log" 2>&1 < /dev/null &
}
port_up() { curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$PORT/"; }
wait_port() {      # attend que le port réponde (0 = oui)
  for _ in 1 2 3 4 5 6 7 8; do port_up && return 0; sleep 1; done; return 1
}
check() {
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/")" = "200" ] &&
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/data")" = "200" ] &&
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/alerts")" = "200" ]
}
restart() {
  kill "$PID" 2>/dev/null
  for _ in 1 2 3 4 5; do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
  kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
  sleep 2
  if port_up; then
    echo "Le port $PORT écoute déjà : un superviseur a relancé le serveur."
  else
    start_server
  fi
  wait_port
  PID=""
  for p in $(pgrep -f "dashboard_server.py"); do is_server_proc "$p" && { PID=$p; break; }; done
}

# --- 4. Remplacement ---
cp "$TEST_DIR/dashboard.html" "$LIVE_DIR/dashboard.html" || die "copie du HTML impossible"
cp "$TEST_DIR/dashboard_server.py" "$LIVE_DIR/dashboard_server.py" || die "copie du serveur impossible"
echo "Nouveaux fichiers copiés. Redémarrage…"
restart
if check; then
  echo
  echo "OK : le tableau de bord en service (port $PORT) utilise la nouvelle version."
  echo "Retour arrière si besoin :"
  echo "  cp $BK/dashboard.html $BK/dashboard_server.py $LIVE_DIR/ && kill \$(pgrep -f 'dashboard_server.py.*--port $PORT') ; cd $CWD && nohup ${ARGS[*]} >/dev/null 2>&1 &"
  exit 0
fi

# --- 5. Échec : retour arrière automatique ---
echo "ÉCHEC du contrôle : restauration de l'ancienne version…" >&2
cp "$BK/dashboard.html" "$LIVE_DIR/dashboard.html"
cp "$BK/dashboard_server.py" "$LIVE_DIR/dashboard_server.py"
restart
if check; then echo "Ancienne version restaurée et opérationnelle (port $PORT)." >&2; else echo "ATTENTION : l'ancienne version ne répond pas non plus ; sauvegarde dans $BK" >&2; fi
exit 1
