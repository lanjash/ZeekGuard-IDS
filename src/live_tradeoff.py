import sys, pandas as pd
GAP = 300
THR = [-0.01, -0.02, -0.03, -0.05, -0.07, -0.09, -0.11, -0.13, -0.15, -0.17]
excl = [tuple(x.split("..")) for x in sys.argv[1:]]
s = pd.read_csv("live_scores_v2.csv"); s["window_start"] = pd.to_datetime(s["window_start"], format="mixed"); s = s.drop_duplicates(["window_start", "device"])
s["fin"] = s["window_start"] + pd.Timedelta(minutes=5)
sc = pd.read_csv("attack_scenarios.csv", parse_dates=["attack_start", "attack_end"])
sc = sc[sc["attack_start"] >= s["window_start"].min()]
def touches(row_dev, a):
    return (row_dev["window_start"] <= a["attack_end"]) & (row_dev["fin"] > a["attack_start"])
norm = s.copy()
for _, a in sc.iterrows():
    norm = norm[~((norm["window_start"] <= a["attack_end"] + pd.Timedelta(minutes=5)) & (norm["fin"] > a["attack_start"] - pd.Timedelta(minutes=5)))]
for a_, b_ in excl:
    norm = norm[~((norm["window_start"] >= pd.Timestamp(a_)) & (norm["window_start"] <= pd.Timestamp(b_)))]
hours = norm["window_start"].nunique() / 60
print(f"période normale : {norm['window_start'].min()} -> {norm['window_start'].max()}  ({hours:.1f} h, {len(norm)} fenêtres)")
def episodes(ts):
    ts = sorted(ts); n = 0; last = None
    for t in ts:
        if last is None or (t - last).total_seconds() > GAP: n += 1
        last = t
    return n
rows = []
for dev, g in norm.groupby("device"):
    d_all = s[s["device"] == dev]
    atk = sc[sc["device"] == dev]
    for t in THR:
        ep = episodes(g[g["score"] < t]["window_start"])
        det = sum(int((d_all[touches(d_all, a)]["score"] < t).any()) for _, a in atk.iterrows())
        rows.append(dict(equipement=dev, seuil=t, alertes_par_jour=round(ep / hours * 24, 1), attaques=f"{det}/{len(atk)}"))
print(pd.DataFrame(rows).pivot(index="seuil", columns="equipement", values=["alertes_par_jour", "attaques"]).sort_index(ascending=False).to_string())
