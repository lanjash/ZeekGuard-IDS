#!/usr/bin/env python3
"""Serveur du tableau de bord (lecture seule, sans dépendance).
Usage sur la VM Zeek : python3 dashboard_server.py --host 0.0.0.0 --port 8080
Place dashboard.html dans le même dossier. Aucune authentification : réseau du labo uniquement."""
import argparse, csv, glob, gzip, json, os, re, shutil, statistics, time
from urllib.parse import parse_qs, urlparse
from collections import deque
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
SCORES, ALERTS, ATTACKS = "/root/live_scores_v2.csv", "/root/alerts_live.log", "/root/attack_scenarios.csv"
CONN = "/opt/zeek/logs/current/conn.log"
DEVICES = ("camera", "printer", "biometric")
FMT = "%Y-%m-%d %H:%M:%S"
KNOWN, FEATURES = "/root/known_devices.csv", "/root/features_v4.csv"
CONFIG = "/root/devices_config.json"   # facultatif : conteneur, MAC, profil, destination par adresse
PHASE1 = {"192.168.1.16", "192.168.1.17", "192.168.1.18"}   # équipements de référence (détection active)
ACTIF_S = 30 * 60   # une imprimante peut rester silencieuse plusieurs minutes
TYPE_LABELS = {"camera": "Caméra", "printer": "Imprimante", "biometric": "Lecteur biométrique"}
STATE = "/root/dashboard_state.json"
IND = ["n_conns", "n_unique_dst", "n_unique_ports", "total_orig_bytes", "total_resp_bytes", "mean_duration",
       "std_duration", "upload_download_ratio", "proto_tcp_ratio", "proto_udp_ratio", "proto_icmp_ratio",
       "mean_interval", "n_novel_dst"]
SEED = [
    {"date": "2026-10-20", "texte": "Coupures de courant, redémarrages de l'hôte"},
    {"date": "2026-10-24", "texte": "Arrêt d'environ 38 heures"},
    {"date": "2026-10-27", "texte": "Deux redémarrages de l'hôte (08:04 et 08:12), trou de capture d'environ 13 minutes"},
    {"date": "2026-10-28", "texte": "Trois redémarrages de l'hôte (10:51, 10:56, 11:11), verrou zeekctl corrompu, Zeek arrêté jusqu'au 29 octobre à 10:22"},
]

def age(path):
    try:
        return round(time.time() - os.path.getmtime(path))
    except OSError:
        return None

def fix(t):
    """Les fenêtres de minuit sont parfois écrites sans l'heure."""
    return t + " 00:00:00" if len(t) == 10 else t

def read_scores():
    rows = {d: {} for d in DEVICES}
    try:
        with open(SCORES, newline="") as f:
            head = f.readline().strip().split(",")
            for r in csv.reader(deque(f, maxlen=1800)):
                if len(r) != len(head):
                    continue
                x = dict(zip(head, r))
                if x.get("device") in rows:
                    rows[x["device"]][fix(x["window_start"])] = x
    except OSError:
        pass
    out = {}
    ends = [max(v) for v in rows.values() if v]
    lim = ""
    if ends:
        try:
            lim = (datetime.strptime(max(ends), FMT) - timedelta(hours=6)).strftime(FMT)
        except ValueError:
            lim = ""
    for d, by_time in rows.items():
        pts = []
        for t in sorted(by_time):
            if t < lim:
                continue
            x = by_time[t]
            try:
                pts.append([t, float(x["score"]), int(float(x["n_conns"])), float(x["threshold"])])
            except (ValueError, KeyError):
                pass
        out[d] = pts
    return out

def read_alerts():
    rows, n24 = [], {d: 0 for d in DEVICES}
    ep24, prev = {d: 0 for d in DEVICES}, {}
    limit = datetime.now() - timedelta(hours=24)
    try:
        with open(ALERTS, errors="ignore") as f:
            for line in f:
                p = line.split()
                if len(p) < 4:
                    continue
                try:
                    t = datetime.strptime(p[0] + " " + p[1], FMT)
                except ValueError:
                    continue
                rows.append([p[0] + " " + p[1], p[3]])
                if t >= limit and p[3] in n24:
                    n24[p[3]] += 1
                    if p[3] not in prev or (t - prev[p[3]]).total_seconds() > 300:
                        ep24[p[3]] += 1
                    prev[p[3]] = t
    except OSError:
        pass
    return rows[-15:][::-1], n24, ep24

def read_attacks():
    limit = (datetime.now() - timedelta(hours=6)).strftime(FMT)
    out = []
    try:
        with open(ATTACKS, newline="") as f:
            for r in csv.DictReader(f):
                if r["attack_start"] >= limit:
                    out.append([r["attack_start"], r["device"], r["scenario_name"]])
    except (OSError, KeyError):
        pass
    return out

def load_state():
    try:
        with open(STATE) as f:
            s = json.load(f)
    except (OSError, ValueError):
        s = {}
    s.setdefault("status", {})
    s.setdefault("incidents", list(SEED))
    return s

def save_state(s):
    with open(STATE, "w") as f:
        json.dump(s, f, ensure_ascii=False, indent=1)

def all_alerts():
    rows = []
    try:
        with open(ALERTS, errors="ignore") as f:
            for line in f:
                p = line.split()
                if len(p) >= 4:
                    rows.append([p[0] + " " + p[1], p[3]])
    except OSError:
        pass
    return rows

def device_detail(name):
    rows = {}
    try:
        with open(SCORES, newline="") as f:
            head = f.readline().strip().split(",")
            for r in csv.reader(f):
                if len(r) == len(head):
                    x = dict(zip(head, r))
                    if x.get("device") == name:
                        rows[fix(x["window_start"])] = x
    except OSError:
        pass
    keys = sorted(rows)
    out = {}
    for i in IND:
        vals = []
        for k in keys:
            try:
                vals.append(float(rows[k][i]))
            except (ValueError, KeyError):
                pass
        if vals:
            out[i] = {"last": vals[-1], "median": statistics.median(vals), "series": vals[-120:]}
    return {"indicators": out, "n": len(keys), "last_window": keys[-1] if keys else None}

def attacks_eval():
    alerts = []
    for ts, dev in all_alerts():
        try:
            alerts.append((datetime.strptime(ts, FMT), ts, dev))
        except ValueError:
            pass
    out = []
    try:
        with open(ATTACKS, newline="") as f:
            for r in csv.DictReader(f):
                try:
                    s = datetime.strptime(r["attack_start"], FMT)
                    e = datetime.strptime(r["attack_end"], FMT)
                except (ValueError, KeyError):
                    continue
                hit = next(((ts, round((t - s).total_seconds())) for t, ts, dev in alerts
                            if dev == r["device"] and s <= t <= e + timedelta(minutes=8)), None)
                out.append({"start": r["attack_start"], "device": r["device"], "scenario": r["scenario_name"],
                            "alert": hit[0] if hit else None, "delay": hit[1] if hit else None})
    except OSError:
        pass
    return out

def health():
    du = shutil.disk_usage("/")
    mem = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":")
                mem[k] = int(v.split()[0])
    except (OSError, ValueError):
        pass
    try:
        with open("/proc/uptime") as f:
            up = float(f.read().split()[0])
    except OSError:
        up = 0
    return {"files": {"conn.log": age(CONN), "live_scores_v2.csv": age(SCORES),
                      "features_v4.csv": age("/root/features_v4.csv")},
            "disk_pct": round(du.used / du.total * 100), "uptime": up,
            "mem_free_mb": round(mem.get("MemAvailable", 0) / 1024),
            "mem_total_mb": round(mem.get("MemTotal", 0) / 1024), "load": os.getloadavg()[0]}

def availability():
    """Part des minutes des dernières 24 h pour lesquelles une fenêtre a été scorée."""
    lim = (datetime.now() - timedelta(hours=24, minutes=5)).strftime("%Y-%m-%d %H:%M")
    seen = set()
    try:
        with open(SCORES) as f:
            next(f, None)
            for line in f:
                t = line[:16]
                if len(t) == 16 and t[10] == " " and t >= lim:
                    seen.add(t)
    except OSError:
        return None
    return round(min(len(seen), 1440) / 1440 * 100, 1)

def snapshot():
    alerts, n24, ep24 = read_alerts()
    devs = read_scores()
    ends = [p[-1][0] for p in devs.values() if p]
    span = None
    if ends:
        try:
            span = [(datetime.strptime(max(ends), FMT) - timedelta(hours=6)).strftime(FMT), max(ends)]
        except ValueError:
            span = None
    return {
        "files": {"conn_age": age(CONN), "scores_age": age(SCORES)},
        "devices": devs,
        "span": span,
        "alerts": alerts,
        "alerts24": n24,
        "episodes24": ep24,
        "availability": availability(),
        "attacks": read_attacks(),
    }

def parc():
    """Équipements de chaque type (known_devices.csv) avec leur dernière fenêtre (features_v4.csv)."""
    per, newest = {}, None
    try:
        with open(FEATURES, newline="") as f:
            head = f.readline().strip().split(",")
            if "src_ip" in head and "n_conns" in head:
                it, ic = head.index("src_ip"), head.index("n_conns")
                for r in csv.reader(deque(f, maxlen=20000)):
                    if len(r) != len(head):
                        continue
                    try:
                        t = datetime.strptime(fix(r[0])[:19], FMT)
                        n = int(float(r[ic]))
                    except ValueError:
                        continue
                    if r[it] not in per or t >= per[r[it]][0]:
                        per[r[it]] = (t, n)
                    if newest is None or t > newest:
                        newest = t
    except OSError:
        pass
    out = {d: [] for d in DEVICES}
    try:
        with open(KNOWN, newline="") as f:
            for r in csv.DictReader(f):
                ty, ip = r.get("device_type"), r.get("ip")
                if ty not in out or not ip:
                    continue
                last = per.get(ip)
                etat = "aucune"
                if last and newest:
                    etat = "actif" if (newest - last[0]).total_seconds() <= ACTIF_S else "silencieux"
                out[ty].append({"ip": ip, "label": r.get("label", ""), "phase": 1 if ip in PHASE1 else 2,
                                "etat": etat, "last": last[0].strftime(FMT) if last else None,
                                "n_conns": last[1] if last else None})
    except OSError:
        pass
    for v in out.values():
        v.sort(key=lambda u: (u["phase"], u["label"]))
    return out

def unit_detail(ip):
    """Configuration et indicateurs d'un équipement (appelé seulement quand on l'ouvre)."""
    ip = ip[:45]
    try:
        with open(CONFIG, encoding="utf-8") as f:
            cfg = dict(json.load(f).get(ip, {}))
    except (OSError, ValueError, AttributeError):
        cfg = {}
    ty = ""
    try:
        with open(KNOWN, newline="") as f:
            for r in csv.DictReader(f):
                if r.get("ip") == ip:
                    ty = r.get("device_type", "")
    except OSError:
        pass
    cfg["type_label"] = TYPE_LABELS.get(ty, ty)
    rows = {}
    try:
        with open(FEATURES, newline="") as f:
            head = f.readline().strip().split(",")
            if "src_ip" in head:
                it = head.index("src_ip")
                for r in csv.reader(f):
                    if len(r) == len(head) and r[it] == ip:
                        rows[fix(r[0])] = dict(zip(head, r))
    except OSError:
        pass
    keys = sorted(rows)
    out = {}
    for i in IND:
        vals = []
        for k in keys:
            try:
                vals.append(float(rows[k][i]))
            except (ValueError, KeyError):
                pass
        if vals:
            out[i] = {"last": vals[-1], "median": statistics.median(vals)}
    return {"ip": ip, "phase": 1 if ip in PHASE1 else 2, "config": cfg, "indicators": out,
            "n": len(keys), "last_window": keys[-1] if keys else None}

# ---------- Détail d'une alerte (affichage seulement) ----------
DEV_IP = {"camera": "192.168.1.16", "printer": "192.168.1.17", "biometric": "192.168.1.18"}
ZEEK_ROOT = "/opt/zeek/logs"
_MED = {}       # équipement -> (heure du calcul, médianes)
_TRAF = {}      # (ip, fenêtre) -> (heure du calcul, résultat)
RX_ALERT = re.compile(r"fenêtre (\d{4}-\d\d-\d\d(?: \d\d:\d\d:\d\d)?).*?score (-?[\d.]+) \(seuil (-?[\d.]+)\)")

def known_labels():
    out = {}
    try:
        with open(KNOWN, newline="") as f:
            for r in csv.DictReader(f):
                if r.get("ip"):
                    out[r["ip"]] = r.get("label", "")
    except OSError:
        pass
    return out

def find_alert(t, dev):
    """Retrouve la ligne d'alerte (heure + équipement) dans alerts_live.log."""
    try:
        with open(ALERTS, errors="ignore") as f:
            for line in f:
                if line.startswith(t):
                    p = line.split()
                    if len(p) >= 4 and p[3] == dev:
                        return line.strip()
    except OSError:
        pass
    return None

def window_row(dev, w):
    """Indicateurs de la fenêtre w pour l'équipement dev (une seule ligne de live_scores_v2.csv)."""
    try:
        with open(SCORES, newline="") as f:
            head = f.readline().strip().split(",")
            for line in f:
                if line.startswith(w) or (w.endswith(" 00:00:00") and line.startswith(w[:10] + ",")):
                    r = next(csv.reader([line]), [])
                    if len(r) == len(head):
                        x = dict(zip(head, r))
                        if x.get("device") == dev and fix(x["window_start"]) == w:
                            return x
    except OSError:
        pass
    return None

def device_medians(dev):
    """Valeurs habituelles (médianes) de chaque indicateur, mises en cache 10 minutes."""
    c = _MED.get(dev)
    if c and time.time() - c[0] < 600:
        return c[1]
    vals = {i: [] for i in IND}
    try:
        with open(SCORES, newline="") as f:
            head = f.readline().strip().split(",")
            idx = {i: head.index(i) for i in IND if i in head}
            idev = head.index("device")
            for r in csv.reader(f):
                if len(r) == len(head) and r[idev] == dev:
                    for i, k in idx.items():
                        try:
                            vals[i].append(float(r[k]))
                        except ValueError:
                            pass
    except (OSError, ValueError):
        pass
    med = {i: statistics.median(v) for i, v in vals.items() if v}
    _MED[dev] = (time.time(), med)
    return med

def window_traffic(ip, w):
    """Destinations et ports réellement contactés par ip pendant [w, w+5 min), lus dans les journaux Zeek."""
    c = _TRAF.get((ip, w))
    if c and time.time() - c[0] < 120:
        return c[1]
    t0 = datetime.strptime(w, FMT).timestamp()
    t1 = t0 + 300
    files = []
    for p in glob.glob(os.path.join(ZEEK_ROOT, "20*", "conn.*.log.gz")):
        try:
            if t0 <= os.path.getmtime(p) <= t1 + 7200:
                files.append(p)
        except OSError:
            pass
    cur = os.path.join(ZEEK_ROOT, "current", "conn.log")
    if time.time() - t0 < 3 * 3600 and os.path.exists(cur):
        files.append(cur)
    dsts, ports, states = {}, {}, {}
    total, sent, n_files = 0, 0.0, 0
    for p in files:
        try:
            f = gzip.open(p, "rt", errors="ignore") if p.endswith(".gz") else open(p, errors="ignore")
        except OSError:
            continue
        n_files += 1
        cols = None
        with f:
            try:
                for line in f:
                    if line.startswith("#"):
                        if line.startswith("#fields"):
                            cols = line.rstrip("\n").split("\t")[1:]
                        continue
                    if not cols:
                        continue
                    try:
                        ts = float(line[:line.index("\t")])
                    except ValueError:
                        continue
                    if ts < t0 or ts >= t1:
                        continue
                    r = dict(zip(cols, line.rstrip("\n").split("\t")))
                    if r.get("id.orig_h") != ip:
                        continue
                    try:
                        if float(r.get("orig_pkts", "0") or 0) <= 0:
                            continue
                    except ValueError:
                        continue
                    ob = r.get("orig_bytes", "-")
                    ob = float(ob) if ob not in ("-", "") else 0.0
                    total += 1
                    sent += ob
                    d = dsts.setdefault(r.get("id.resp_h", "?"), [0, 0.0])
                    d[0] += 1
                    d[1] += ob
                    pk = (r.get("proto", "?"), r.get("id.resp_p", "?"))
                    ports[pk] = ports.get(pk, 0) + 1
                    st = r.get("conn_state", "?")
                    states[st] = states.get(st, 0) + 1
            except (OSError, EOFError):
                pass
    lab = known_labels()
    res = {"available": n_files > 0, "total": total, "bytes": sent,
           "n_dst": len(dsts), "n_ports": len(ports),
           "dsts": [{"ip": k, "label": lab.get(k, ""), "n": v[0], "bytes": v[1]}
                    for k, v in sorted(dsts.items(), key=lambda kv: -kv[1][0])[:10]],
           "ports": [{"proto": k[0], "port": k[1], "n": v}
                     for k, v in sorted(ports.items(), key=lambda kv: -kv[1])[:10]],
           "states": [{"state": k, "n": v} for k, v in sorted(states.items(), key=lambda kv: -kv[1])[:5]]}
    if len(_TRAF) > 60:
        _TRAF.clear()
    _TRAF[(ip, w)] = (time.time(), res)
    return res

def alert_detail(t, dev):
    if dev not in DEVICES:
        return {"error": "équipement inconnu"}
    try:
        datetime.strptime(t, FMT)
    except ValueError:
        return {"error": "heure invalide"}
    line = find_alert(t, dev)
    if not line:
        return {"error": "alerte introuvable"}
    m = RX_ALERT.search(line)
    w = fix(m.group(1)) if m else None
    out = {"line": line, "device": dev, "ip": DEV_IP.get(dev), "window": w,
           "score": float(m.group(2)) if m else None, "thr": float(m.group(3)) if m else None,
           "indicators": {}, "traffic": None}
    if w:
        row, med = window_row(dev, w), device_medians(dev)
        for i in IND:
            try:
                out["indicators"][i] = {"value": float(row[i]), "median": med.get(i)}
            except (TypeError, ValueError, KeyError):
                pass
        try:
            out["traffic"] = window_traffic(DEV_IP[dev], w)
        except (ValueError, KeyError, OSError):
            out["traffic"] = None
    return out

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        if path in ("/", "/index.html", "/dashboard.html"):
            try:
                with open(os.path.join(HERE, "dashboard.html"), "rb") as f:
                    self._send(200, "text/html; charset=utf-8", f.read())
            except OSError:
                self._send(404, "text/plain; charset=utf-8", b"dashboard.html introuvable")
        elif path == "/api/data":
            self._json(snapshot())
        elif path == "/api/device":
            self._json(device_detail(parse_qs(u.query).get("name", ["camera"])[0]))
        elif path == "/api/alerts":
            st = load_state()["status"]
            self._json({"alerts": [[t, d, st.get(t + "|" + d, "a_examiner")] for t, d in all_alerts()[-500:][::-1]]})
        elif path == "/api/tests":
            self._json(attacks_eval())
        elif path == "/api/alert":
            q = parse_qs(u.query)
            self._json(alert_detail(q.get("t", [""])[0][:19], q.get("d", [""])[0][:20]))
        elif path == "/api/parc":
            self._json(parc())
        elif path == "/api/unit":
            self._json(unit_detail(parse_qs(u.query).get("ip", [""])[0]))
        elif path == "/api/health":
            h = health()
            h["incidents"] = load_state()["incidents"]
            self._json(h)
        else:
            self._send(404, "text/plain; charset=utf-8", b"introuvable")

    def _json(self, obj):
        self._send(200, "application/json; charset=utf-8", json.dumps(obj).encode())

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            b = json.loads(self.rfile.read(n) or b"{}")
            s = load_state()
            if self.path == "/api/status" and b.get("status") in ("a_examiner", "vraie", "fausse"):
                s["status"][str(b["key"])] = b["status"]
            elif self.path == "/api/incident" and str(b.get("texte", "")).strip():
                s["incidents"].append({"date": str(b.get("date", ""))[:10], "texte": str(b["texte"])[:300]})
            else:
                return self._send(400, "text/plain; charset=utf-8", b"requete invalide")
            save_state(s)
            self._json({})
        except (ValueError, OSError, KeyError):
            self._send(400, "text/plain; charset=utf-8", b"erreur")

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    print(f"Tableau de bord sur http://{a.host}:{a.port}")
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()
