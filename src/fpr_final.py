#!/usr/bin/env python3
"""
Mesure FINALE : le seuil est choisi sur une période de calibration, puis le taux de fausses
alertes est mesuré sur une AUTRE période normale, et la détection est évaluée sur les attaques
postérieures à l'entraînement. Aucun seuil n'est choisi avec les données de test.

Usage :
    python3 fpr_final.py features_v4.csv --model-dir models_v4/ --scenarios attack_scenarios.csv \
        --cal-from "2026-10-22 00:00:00" --cal-to "2026-10-24 00:00:00" \
        --test-from "2026-10-24 00:00:00" --test-to "2026-10-24 17:10:00" --budget 2
"""
import argparse
import joblib
import numpy as np
import pandas as pd

from feature_engineering import model_feature_columns, score_windows
from measure_fpr import DEVICES, FEATURE_COLUMNS, load_attack_windows, wilson


def clean_normal(dev, attacks_ip, step):
    near = set()
    for w in attacks_ip:
        near.update([w - step, w, w + step])
    normal = dev[~dev["window_start"].isin(near)]
    broken = (normal["n_conns"] >= 10) & (normal["total_orig_bytes"] == 0)
    return normal[~broken]


def episodes(window_starts, step):
    ws = sorted(window_starts)
    return sum(1 for i, w in enumerate(ws) if i == 0 or w - ws[i - 1] != step)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("features_csv")
    ap.add_argument("--model-dir", required=True)
    ap.add_argument("--scenarios", required=True)
    ap.add_argument("--cal-from", required=True)
    ap.add_argument("--cal-to", required=True)
    ap.add_argument("--test-from", required=True)
    ap.add_argument("--test-to", required=True)
    ap.add_argument("--budget", type=float, default=2.0, help="fausses alertes/jour visées")
    ap.add_argument("--attacks-from", default="2026-10-02",
                    help="seules les attaques postérieures à cette date sont évaluées (hors entraînement)")
    ap.add_argument("--window", default="5min")
    a = ap.parse_args()

    df = pd.read_csv(a.features_csv)
    df["window_start"] = pd.to_datetime(df["window_start"])
    df["std_duration"] = df["std_duration"].fillna(0)
    step = pd.Timedelta(a.window)
    per_day = int(pd.Timedelta(days=1) / step)
    attacks = load_attack_windows(a.scenarios, a.window)
    sc = pd.read_csv(a.scenarios)
    sc["attack_start"] = pd.to_datetime(sc["attack_start"])
    sc["attack_end"] = pd.to_datetime(sc["attack_end"])
    sc = sc[sc["attack_start"] >= pd.Timestamp(a.attacks_from)]

    summary = []
    for label, ip in DEVICES.items():
        try:
            model = joblib.load(f"{a.model_dir}/isoforest_{label}.joblib")
        except FileNotFoundError:
            continue
        cols = model_feature_columns(a.model_dir, label, FEATURE_COLUMNS)
        dev = df[df["src_ip"] == ip].dropna(subset=cols)
        normal = clean_normal(dev, attacks[attacks["src_ip"] == ip]["window_start"], step)
        cal = normal[(normal["window_start"] >= pd.Timestamp(a.cal_from)) & (normal["window_start"] < pd.Timestamp(a.cal_to))]
        tst = normal[(normal["window_start"] >= pd.Timestamp(a.test_from)) & (normal["window_start"] <= pd.Timestamp(a.test_to))]
        if len(cal) < 100 or len(tst) < 10:
            print(f"{label}: données insuffisantes (calibration {len(cal)}, test {len(tst)})")
            continue
        s_cal = score_windows(model, cal, cols)
        thr = float(np.quantile(s_cal, min(1.0, a.budget / per_day)))
        s_tst = score_windows(model, tst, cols)
        flag = s_tst < thr
        fp, n = int(flag.sum()), len(s_tst)
        lo, hi = wilson(fp, n)
        ep = episodes(tst["window_start"][flag].tolist(), step)
        # attaques hors entraînement
        det, tot = 0, 0
        detail = []
        for _, r in sc[sc["src_ip"] == ip].iterrows():
            wins = pd.date_range(r["attack_start"].floor(a.window), r["attack_end"], freq=a.window)
            rows = dev[dev["window_start"].isin(wins)]
            if not len(rows):
                continue
            m = float(score_windows(model, rows, cols).min())
            tot += 1
            det += int(m < thr)
            detail.append((r["scenario_name"], r["attack_start"], m))
        summary.append(dict(equipement=label, seuil=round(thr, 4), fenetres_calib=len(cal), fenetres_test=n,
                            fausses_alertes=fp, par_jour=round(fp / n * per_day, 1),
                            ic95_jour=f"[{lo*per_day:.1f} ; {hi*per_day:.1f}]", episodes=ep,
                            attaques_detectees=f"{det}/{tot}"))
        print(f"\n{label.upper()} : attaques évaluées (score minimal ; détectée si < {thr:.4f})")
        for name, t, m in detail:
            print(f"   {t}  {name:20s} {m:8.4f}  {'DÉTECTÉE' if m < thr else 'manquée'}")
    print("\nRÉSUMÉ (seuil choisi sur la calibration, mesuré sur le test)")
    print(pd.DataFrame(summary).to_string(index=False))


if __name__ == "__main__":
    main()
