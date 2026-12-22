"""The saved model: IsolationForest + LightGBM behind one score() call."""
from __future__ import annotations

import math

import lightgbm as lgb
import numpy as np


class HybridModel:
    def __init__(self, iso, if_idx, if_range, boosters, blend, blend_scale, threshold, features):
        self.iso, self.if_idx, self.if_range = iso, list(if_idx), tuple(if_range)
        self.boosters, self.blend, self.blend_scale = list(boosters), float(blend), float(blend_scale)
        self.threshold, self.features = float(threshold), list(features)
        self._loaded = None

    def __getstate__(self):
        return {**self.__dict__, "_loaded": None}

    def score(self, feats: dict) -> dict:
        """risk_score is 0-100 with the HOLD line at exactly 50. It ranks payments; it is not a fraud probability."""
        if self._loaded is None:
            self._loaded = [lgb.Booster(model_str=s) for s in self.boosters]
        x = np.array([[float(feats[f]) for f in self.features]])
        lo, hi = self.if_range
        an = float(np.clip((-self.iso.score_samples(x[:, self.if_idx])[0] - lo) / (hi - lo), 0, 1))
        x2 = np.column_stack([x, [an]])
        z = [float(b.predict(x2, raw_score=True, num_threads=1)[0]) for b in self.boosters_()]
        p = float(np.mean([1 / (1 + math.exp(-v)) for v in z]))
        contrib = np.mean([b.predict(x2, pred_contrib=True, num_threads=1)[0] for b in self.boosters_()], axis=0)[:-1]
        final = (1 - self.blend) * p + self.blend * an * self.blend_scale
        logit = lambda v: math.log(min(max(v, 1e-9), 1 - 1e-9) / (1 - min(max(v, 1e-9), 1 - 1e-9)))
        names = self.features + ["anomaly_score"]
        order = np.argsort(-np.abs(contrib))[:5]
        return {"risk_score": round(100 / (1 + math.exp(-(logit(final) - logit(self.threshold)))), 1),
                "ml_hold": final >= self.threshold, "anomaly_score": round(an, 4), "classifier_score": round(p, 6),
                "top_factors": [{"feature": names[i], "value": round(float(x2[0, i]), 4), "effect": round(float(contrib[i]), 3)}
                                for i in order]}

    def boosters_(self):
        return self._loaded
