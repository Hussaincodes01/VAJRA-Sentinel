"""Train the hybrid risk model: IsolationForest (anomaly) + LightGBM (classifier).

    python train_model.py [--data DIR] [--out model_bundle.joblib]

DIR holds accounts.csv, requests.csv, receipts.csv and labels.csv (default: current directory).
Split: by sender_id, from accounts.csv. Every choice is made on val; test is scored once, at the end.
If ground_truth_hidden.csv is present it is used only for an extra report, never for training or choices.
"""
from __future__ import annotations

import argparse
import csv
import json
import time
import warnings
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, confusion_matrix

from features import FEATURES, BadRequest, EngineState, clean, parse_time
from scoring import HybridModel

warnings.filterwarnings("ignore", message="X does not have valid feature names")
IF_FEATURES = [f for f in FEATURES if f not in ("is_btc", "hour_dev", "n_prior", "is_ist_as_utc")]
SEEDS = (0, 1, 2)


def rows(path):
    with open(path, newline="") as f:
        yield from csv.DictReader(f)


def build(data: Path):
    """Replay the whole history in arrival order. Returns features, labels, splits and row info."""
    split = {r["sender_id"]: r["split"] for r in rows(data / "accounts.csv")}
    label = {r["tx_id"]: int(r["label"]) for r in rows(data / "labels.csv")}
    items, bad = [], 0
    for q, rc in zip(rows(data / "requests.csv"), rows(data / "receipts.csv"), strict=True):
        if q["tx_id"] != rc["tx_id"]:
            raise SystemExit("requests.csv and receipts.csv are not aligned row by row")
        items.append((parse_time(rc["received_at_utc"])[0], int(rc["ingest_seq"]), q))
    items.sort(key=lambda x: (x[0], x[1]))
    state, seen = EngineState(), set()
    X, y, s, ids, assets, dup = [], [], [], [], [], 0
    for received, _, q in items:
        if q["tx_id"] in seen:                      # retry of the same payment: keep the first arrival
            dup += 1
            continue
        try:
            r = clean(q, received)
        except BadRequest:
            bad += 1
            continue
        seen.add(r["tx_id"])
        f = state.features(r)                       # measured against the past only ...
        state.observe(r)                            # ... and only then added to it
        X.append([f[k] for k in FEATURES])
        y.append(label.get(r["tx_id"], 0)); s.append(split[r["sender_id"]])
        ids.append(r["tx_id"]); assets.append(r["asset"])
    print(f"rows {len(items):,} | duplicate retries removed {dup:,} | unreadable {bad} | kept {len(X):,}")
    return np.array(X, dtype=np.float64), np.array(y), np.array(s), np.array(ids), np.array(assets)


def focal(gamma=2.0, alpha=0.75):
    """Focal loss: down-weights easy examples so the rare class is not drowned out."""
    def fobj(z, ds):
        t = ds.get_label()
        p = np.clip(1 / (1 + np.exp(-z)), 1e-7, 1 - 1e-7)
        pt, a = np.where(t == 1, p, 1 - p), np.where(t == 1, alpha, 1 - alpha)
        sign = np.where(t == 1, 1.0, -1.0)
        q = 1 - pt
        g_pt = a * (gamma * q ** (gamma - 1) * np.log(pt) - q ** gamma / pt)      # d loss / d pt
        dpt = sign * p * (1 - p)
        grad = g_pt * dpt
        h_pt = a * (-gamma * (gamma - 1) * q ** (gamma - 2) * np.log(pt) + 2 * gamma * q ** (gamma - 1) / pt + q ** gamma / pt ** 2)
        hess = h_pt * dpt ** 2 + g_pt * sign * p * (1 - p) * (1 - 2 * p)
        return grad, np.maximum(hess, 1e-6)
    return fobj


def fit_lgb(Xt, yt, Xv, yv, kind, seed):
    ratio = (yt == 0).sum() / max(1, (yt == 1).sum())
    params = dict(learning_rate=0.03, num_leaves=15, min_data_in_leaf=80, feature_fraction=0.7, bagging_fraction=0.8,
                  bagging_freq=1, lambda_l2=5.0, max_bin=127, num_threads=2, seed=seed, verbosity=-1, metric="None",
                  deterministic=True, force_row_wise=True)
    if kind == "focal":
        params["objective"] = focal()
    else:
        params["objective"] = "binary"
        params["scale_pos_weight"] = {"plain": 1.0, "sqrt_weight": ratio ** 0.5, "full_weight": ratio}[kind]
    log = {}
    ap = lambda z, ds: ("pr_auc", average_precision_score(ds.get_label(), z), True)
    tr = lgb.Dataset(Xt, yt)
    m = lgb.train(params, tr, 1200, valid_sets=[lgb.Dataset(Xv, yv, reference=tr)], valid_names=["val"], feval=ap,
                  callbacks=[lgb.early_stopping(100, verbose=False), lgb.record_evaluation(log)])
    return m, log["val"]["pr_auc"]


def raw_prob(m, X):
    z = m.predict(X, raw_score=True, num_threads=2)
    return 1 / (1 + np.exp(-z))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default=".")
    ap.add_argument("--out", default="model_bundle.joblib")
    ap.add_argument("--false-alarm-budget", type=float, default=0.003,
                    help="share of legitimate val payments the model alone may hold (default 0.3%%)")
    ap.add_argument("--quick", action="store_true", help="one setting and one seed, for pipeline checks; not for release")
    a = ap.parse_args()
    kinds, seeds = (("full_weight",), SEEDS[:1]) if a.quick else (("plain", "sqrt_weight", "full_weight", "focal"), SEEDS)
    data, t0 = Path(a.data), time.time()
    X, y, s, ids, assets = build(data)
    tr, va, te = s == "train", s == "val", s == "test"
    print(f"features built in {time.time() - t0:.0f} s | " + " | ".join(
        f"{n} {m.sum():,} rows, {y[m].sum()} fraud ({y[m].mean():.3%})" for n, m in (("train", tr), ("val", va), ("test", te))))

    # 1. anomaly model: learns what ordinary traffic looks like; reported fraud is left out of its training rows
    idx = [FEATURES.index(f) for f in IF_FEATURES]
    iso = IsolationForest(n_estimators=100, max_samples=4096, random_state=0, n_jobs=1).fit(X[tr & (y == 0)][:, idx])
    anomaly = -iso.score_samples(X[:, idx])
    lo, hi = np.quantile(anomaly[tr], [0.01, 0.999])
    anomaly = np.clip((anomaly - lo) / (hi - lo), 0, 1)
    X2 = np.column_stack([X, anomaly])
    print(f"\nIsolationForest alone     val PR-AUC {average_precision_score(y[va], anomaly[va]):.4f}")

    # 2. classifier: pick the imbalance treatment, and whether it sees the anomaly score, on val
    runs = {}
    for kind in kinds:
        for hyb, D in ((False, X), (True, X2))[a.quick:]:
            fits = [fit_lgb(D[tr], y[tr], D[va], y[va], kind, sd) for sd in seeds]
            p = np.mean([raw_prob(m, D[va]) for m, _ in fits], axis=0)
            runs[kind, hyb] = (average_precision_score(y[va], p), [m for m, _ in fits], fits[0][1])
            print(f"LightGBM {kind:<12}{'+ anomaly' if hyb else '         '}   val PR-AUC {runs[kind, hyb][0]:.4f}"
                  f"   (seeds {' '.join(f'{max(c):.4f}' for _, c in fits)})")
    best = max((k for k in runs if k[1]), key=lambda k: runs[k][0])      # the shipped model is the hybrid
    _, boosters, curve = runs[best]
    p = np.mean([raw_prob(m, X2) for m in boosters], axis=0)

    # 3. optional late blend with the anomaly score
    blends = {w: average_precision_score(y[va], (1 - w) * p[va] + w * anomaly[va] * p[va].max()) for w in (0, .02, .05, .1, .2)}
    w = max(blends, key=blends.get)
    scale = float(p[va].max())
    final = (1 - w) * p + w * anomaly * scale
    print(f"chosen: {best[0]} + anomaly feature, extra blend weight {w} (val {', '.join(f'{k}:{v:.4f}' for k, v in blends.items())})")

    # 4. threshold from the false-alarm budget on val
    thr = float(np.quantile(final[va & (y == 0)], 1 - a.false_alarm_budget))
    model = HybridModel(iso=iso, if_idx=idx, if_range=(float(lo), float(hi)),
                        boosters=[m.model_to_string(num_iteration=m.best_iteration) for m in boosters],
                        blend=w, blend_scale=scale, threshold=thr, features=list(FEATURES))
    joblib.dump(model, a.out, compress=3)

    # 5. reports
    report = {"imbalance_treatment": best[0], "blend": w, "threshold": thr, "val_curve_seed0": [round(c, 5) for c in curve]}
    for n, m in (("val", va), ("test", te)):
        pred = (final[m] >= thr).astype(int)
        cm = confusion_matrix(y[m], pred)
        prauc = average_precision_score(y[m], final[m])
        (tn, fp), (fn, tp) = cm
        report[n] = {"pr_auc": round(prauc, 4), "confusion_matrix": cm.tolist(), "baseline": round(float(y[m].mean()), 5)}
        print(f"\n{n.upper()}  PR-AUC {prauc:.4f}  (random guessing would score {y[m].mean():.4f})")
        print(f"                 predicted OK   predicted HOLD\n  labelled OK    {tn:>12,}   {fp:>14,}\n  labelled fraud {fn:>12,}   {tp:>14,}")
        print(f"  recall {tp / (tp + fn):.1%} | precision {tp / max(1, tp + fp):.1%} | legitimate held {fp / (fp + tn):.2%}")
        for asset in ("INR", "BTC"):
            k = m & (assets == asset)
            v = average_precision_score(y[k], final[k])
            report[n][f"pr_auc_{asset}"] = round(v, 4)
            print(f"  {asset}: PR-AUC {v:.4f} on {y[k].sum()} labelled frauds")

    truth = data / "ground_truth_hidden.csv"
    if truth.exists():
        g = {r["tx_id"]: (int(r["true_label"]), r["scenario"]) for r in rows(truth)}
        yt = np.array([g[i][0] for i in ids]); sc = np.array([g[i][1] for i in ids])
        print(f"\nAgainst the hidden true labels (evaluation only): val PR-AUC {average_precision_score(yt[va], final[va]):.4f}"
              f" | test PR-AUC {average_precision_score(yt[te], final[te]):.4f}")
        report["val"]["pr_auc_true_labels"] = round(average_precision_score(yt[va], final[va]), 4)
        report["test"]["pr_auc_true_labels"] = round(average_precision_score(yt[te], final[te]), 4)
        report["test"]["by_scenario"] = {}
        for k in sorted(set(sc[te & (yt == 1)])):
            q = te & (yt == 1) & (sc == k)
            report["test"]["by_scenario"][k] = [int((final[q] >= thr).sum()), int(q.sum())]
            print(f"  {k:<28} caught {(final[q] >= thr).sum():>4} / {q.sum()}")
    json.dump(report, open(Path(a.out).with_name("training_report.json"), "w"), indent=1)
    print(f"\nsaved {a.out} ({Path(a.out).stat().st_size / 1e6:.1f} MB) in {time.time() - t0:.0f} s")


if __name__ == "__main__":
    main()
