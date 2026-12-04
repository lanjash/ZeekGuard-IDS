#!/usr/bin/env python3
"""glpi_tickets.py : crée un ticket GLPI par épisode d'alerte (lecture seule sur le détecteur).

- Lit alerts_live.log (modèle), alerts_range.log (règle de plage) ET alerts_fast.log (détection rapide,
  fenêtre de 60 s), 3 SMD d'origine : .16, .17, .18.
- Les trois sources partagent le même regroupement par épisode : un balayage détecté par la règle puis
  par le modèle ne crée qu'UN ticket.
- Un épisode = alertes d'une même adresse séparées de moins de 5 minutes -> UN ticket.
- Au premier lancement, ne traite pas l'historique (se place en fin de fichier).
- Si GLPI est injoignable, les tickets restent en file d'attente et sont renvoyés ensuite.
- Aucune dépendance externe. Identifiants dans /root/glpi.env (chmod 600).

Options :
  --dry-run   affiche les épisodes de TOUT le journal, sans appeler GLPI ni écrire l'état
  --test      crée un ticket de test et s'arrête
"""
import argparse, html, json, os, re, sys, time
import urllib.parse, urllib.request, urllib.error
from datetime import datetime

ALERT_LOG = "/root/alerts_live.log"
RANGE_LOG = "/root/alerts_range.log"
FAST_LOG = "/root/alerts_fast.log"
STATE = "/root/glpi_state.json"
ENV = "/root/glpi.env"
ALLOWED_IPS = {"192.168.1.16", "192.168.1.17", "192.168.1.18"}
LABELS = {"192.168.1.16": "SMD-CAM", "192.168.1.17": "SMD-IMP", "192.168.1.18": "SMD-BIO"}
EPISODE_GAP = 300          # secondes : au-delà, nouvelle alerte = nouvel épisode
PENDING_MAX_AGE = 86400    # secondes : on abandonne un ticket en attente après 24 h
TIMEOUT = 10

RX_RANGE = re.compile(
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ALERTE-PLAGE (\w+) \(([\d.]+)\) "
    r"fenêtre (.+?) \(\+5 min\) (.+)$"
)
RX_FAST = re.compile(
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ALERTE-RAPIDE (\w+) \(([\d.]+)\) "
    r"fenêtre (.+?) \(\+60 s\) (.+)$"
)
RX = re.compile(
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ALERTE (\w+) \(([\d.]+)\) "
    r"fenêtre (.+?) \(\+5 min\) score (-?[\d.]+) \(seuil (-?[\d.]+)\) n_conns=(\d+)"
)


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"{now()} {msg}", flush=True)


def ts(s):
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").timestamp()


def load_env():
    cfg = {}
    with open(ENV, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    for k in ("GLPI_URL", "CLIENT_ID", "CLIENT_SECRET", "GLPI_USER", "GLPI_PASSWORD"):
        if not cfg.get(k):
            raise SystemExit(f"{ENV} : champ manquant {k}")
    cfg["GLPI_URL"] = cfg["GLPI_URL"].rstrip("/")
    return cfg


def http(method, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def get_token(cfg):
    body = urllib.parse.urlencode({
        "grant_type": "password", "client_id": cfg["CLIENT_ID"],
        "client_secret": cfg["CLIENT_SECRET"], "username": cfg["GLPI_USER"],
        "password": cfg["GLPI_PASSWORD"], "scope": "api",
    }).encode()
    code, text = http("POST", cfg["GLPI_URL"] + "/api.php/token", body,
                      {"Content-Type": "application/x-www-form-urlencoded"})
    if code != 200:
        raise RuntimeError(f"jeton refusé (HTTP {code}) : {text[:200]}")
    return json.loads(text)["access_token"]


def create_ticket(cfg, token, name, content):
    payload = json.dumps({"name": name, "content": content}).encode()
    code, text = http("POST", cfg["GLPI_URL"] + "/api.php/v2.3/Assistance/Ticket", payload,
                      {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    if code not in (200, 201):
        raise RuntimeError(f"création refusée (HTTP {code}) : {text[:300]}")
    return text[:200]


def build_ticket(a):
    label = LABELS.get(a["ip"], a["ip"])
    name = f"[IDS] Comportement anormal : {label} ({a['ip']})"
    lines = [
        "<b>Alerte du système de détection d'intrusion (Zeek + Isolation Forest)</b>",
        f"Équipement : {html.escape(label)} ({a['ip']}), type {html.escape(a['type'])}",
        f"Alerte levée le : {a['at']}",
        f"Fenêtre analysée : {html.escape(a['window'])} ({'+60 s' if a['source'] == 'rapide' else '+5 min'})",
    ]
    if a["source"] == "rapide":
        lines += [
            "Détection <b>rapide</b> : règle de plage sur fenêtre glissante de 60 secondes",
            f"Indicateurs hors plage : {html.escape(a['detail'])}",
        ]
    elif a["source"] == "plage":
        lines += [
            "Détection par <b>règle de plage</b> (volume au-delà de la plage normale de l'équipement)",
            f"Indicateurs hors plage : {html.escape(a['detail'])}",
        ]
    else:
        lines += [
            "Détection par le <b>modèle</b> (Isolation Forest)",
            f"Score : {a['score']} (seuil {a['thr']})",
            f"Connexions dans la fenêtre : {a['n_conns']}",
        ]
    lines += [
        "Premier signal d'un épisode : les alertes suivantes de cet équipement "
        "(moins de 5 minutes d'écart) ne créent pas de nouveau ticket.",
        "À qualifier : vraie alerte ou fausse alerte.",
    ]
    return name, "<br>".join(lines)


def parse(line):
    m = RX.match(line)
    if m:
        at, typ, ip, win, score, thr, n = m.groups()
        if ip not in ALLOWED_IPS:
            return None
        return {"at": at, "type": typ, "ip": ip, "window": win, "score": score, "thr": thr,
                "n_conns": n, "source": "modele"}
    m = RX_RANGE.match(line)
    if m:
        at, typ, ip, win, detail = m.groups()
        if ip not in ALLOWED_IPS:
            return None
        return {"at": at, "type": typ, "ip": ip, "window": win, "detail": detail, "source": "plage"}
    m = RX_FAST.match(line)
    if m:
        at, typ, ip, win, detail = m.groups()
        if ip not in ALLOWED_IPS:
            return None
        return {"at": at, "type": typ, "ip": ip, "window": win, "detail": detail, "source": "rapide"}
    return None


def load_state():
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def save_state(st):
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, STATE)


def read_all(path):
    out = []
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                a = parse(line)
                if a:
                    out.append(a)
    return out


def dry_run():
    alerts = sorted(read_all(ALERT_LOG) + read_all(RANGE_LOG) + read_all(FAST_LOG), key=lambda a: a["at"])
    last = {}
    n = 0
    for a in alerts:
        t = ts(a["at"])
        if a["ip"] not in last or t - last[a["ip"]] > EPISODE_GAP:
            n += 1
            print(f"NOUVEAU TICKET  {a['at']}  {a['ip']} {a['type']}  source {a['source']}")
        last[a["ip"]] = t
    print(f"\n{n} ticket(s) auraient été créés pour tout l'historique des deux journaux.")


def flush_pending(cfg, st):
    """Envoie la file d'attente. Retourne True si tout est parti."""
    if not st["pending"]:
        return True
    try:
        token = get_token(cfg)
    except Exception as e:
        log(f"GLPI injoignable ou jeton refusé, {len(st['pending'])} ticket(s) en attente : {e}")
        return False
    remaining = []
    for p in st["pending"]:
        if time.time() - p["queued"] > PENDING_MAX_AGE:
            log(f"ABANDON (plus de 24 h en attente) : {p['name']} ({p['at']})")
            continue
        try:
            resp = create_ticket(cfg, token, p["name"], p["content"])
            log(f"TICKET CRÉÉ : {p['name']} (alerte du {p['at']}) -> {resp}")
        except Exception as e:
            log(f"ÉCHEC, remis en attente : {p['name']} : {e}")
            remaining.append(p)
    st["pending"] = remaining
    save_state(st)
    return not remaining


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--test", action="store_true")
    args = ap.parse_args()

    if args.dry_run:
        dry_run()
        return

    cfg = load_env()

    if args.test:
        token = get_token(cfg)
        print(create_ticket(cfg, token, "[TEST IDS] Ticket de test du script glpi_tickets.py",
                            "Ticket de test, à supprimer."))
        return

    st = load_state()
    size = os.path.getsize(ALERT_LOG)
    rsize = os.path.getsize(RANGE_LOG) if os.path.exists(RANGE_LOG) else 0
    fsize = os.path.getsize(FAST_LOG) if os.path.exists(FAST_LOG) else 0
    if st is None:
        # Premier lancement : on ignore l'historique
        save_state({"offset": size, "offset_range": rsize, "offset_fast": fsize, "last": {}, "pending": []})
        log(f"Initialisation : positions {size} et {rsize}, historique ignoré.")
        return
    if "offset_range" not in st:     # mise à jour depuis la version à un seul journal
        st["offset_range"] = rsize
        log(f"Journal de plage pris en compte à partir de la position {rsize}.")

    if "offset_fast" not in st:      # mise à jour depuis la version à deux journaux
        st["offset_fast"] = fsize
        log(f"Journal rapide pris en compte à partir de la position {fsize}.")

    if size < st["offset"]:      # journal tronqué ou remplacé
        st["offset"] = 0
    if rsize < st["offset_range"]:
        st["offset_range"] = 0
    if fsize < st["offset_fast"]:
        st["offset_fast"] = 0

    new_alerts = []
    for path, key in ((ALERT_LOG, "offset"), (RANGE_LOG, "offset_range"), (FAST_LOG, "offset_fast")):
        if not os.path.exists(path):
            continue
        with open(path, "rb") as f:
            f.seek(st[key])
            data = f.read()
        end = data.rfind(b"\n")      # ne traiter que les lignes complètes
        if end >= 0:
            chunk = data[: end + 1]
            st[key] += len(chunk)
            for line in chunk.decode("utf-8", "replace").splitlines():
                a = parse(line)
                if a:
                    new_alerts.append(a)

    for a in sorted(new_alerts, key=lambda a: a["at"]):
        t = ts(a["at"])
        prev = st["last"].get(a["ip"])
        if prev is None or t - prev > EPISODE_GAP:
            name, content = build_ticket(a)
            st["pending"].append({"name": name, "content": content, "at": a["at"], "queued": time.time()})
            log(f"Nouvel épisode : {a['ip']} {a['type']} à {a['at']} (source {a['source']})")
        st["last"][a["ip"]] = t

    save_state(st)
    flush_pending(cfg, st)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"ERREUR : {e}")
        sys.exit(1)
