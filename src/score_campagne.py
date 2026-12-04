import sys, joblib, pandas as pd
sys.path.insert(0, ".")
from read_zeek_logs import read_zeek_log
from feature_engineering import filter_scope, build_features, load_state, model_feature_columns, score_windows

DEFAULT_COLS = ["n_conns","n_unique_dst","n_unique_ports","total_orig_bytes","total_resp_bytes",
                "mean_duration","std_duration","upload_download_ratio","proto_tcp_ratio",
                "proto_udp_ratio","proto_icmp_ratio","mean_interval","n_novel_dst",
                "hour_sin","hour_cos","is_weekend"]
THRESHOLDS = [0.0, -0.01, -0.02, -0.03, -0.05, -0.07]

df = filter_scope(read_zeek_log("conn_campagne.log"), "192.168.1.0/24")
feat = build_features(df, "5min", load_state("dest_state_v4.json"))
feat["window_start"] = pd.to_datetime(feat["window_start"])
feat["std_duration"] = feat["std_duration"].fillna(0)

sc = pd.read_csv("attack_log.csv", parse_dates=["attack_start", "attack_end"])
sc["attack_start"] = sc["attack_start"].dt.floor("5min")

rows = []
for kind, mdir in [("saisonnier", "models_v4"), ("classique", "models_v4_plain")]:
    models = {}
    for _, s in sc.iterrows():
        dev = s["device"]
        if dev not in models:
            models[dev] = joblib.load(f"{mdir}/isoforest_{dev}.joblib")
        w = feat[(feat["src_ip"] == s["src_ip"]) & (feat["window_start"] >= s["attack_start"]) & (feat["window_start"] <= s["attack_end"])]
        if w.empty:
            continue
        cols = model_feature_columns(mdir, dev, DEFAULT_COLS)
        for ts, sco in zip(w["window_start"], score_windows(models[dev], w, cols)):
            rows.append(dict(modele=kind, device=dev, scenario=s["scenario_name"], window_start=ts, score=round(float(sco), 3)))

res = pd.DataFrame(rows)
res.to_csv("resultats_labo/scores_campagne.csv", index=False)
print(res.to_string(index=False))
print("\nAttaques detectees par seuil :")
for (kind, dev), g in res.groupby(["modele", "device"]):
    print(kind, dev, {t: f"{int((g.score < t).sum())}/{len(g)}" for t in THRESHOLDS})
