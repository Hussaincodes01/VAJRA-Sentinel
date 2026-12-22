#!/usr/bin/env python3
"""VAJRA synthetic payment-request dataset generator.

Produces payment requests in the exact VAJRA protocol shape
(tx_id, request_id, asset, amount_minor, sender_id, recipient_id, device_id,
session_id, created_at_utc, expires_at_utc, request_digest) for a fictional
population of BTC/INR wallet users in India, with:

  * heterogeneous personas and household device sharing
  * seasonality (salary days, weekends, festival periods)
  * legitimate behaviour that looks suspicious (phone change, travel, big
    purchases, typos, festival gifting, bill-split bursts, rent)
  * fraud campaigns modelled on common Indian digital-payment scams, with mule
    recipients reused across victims and a scam type that only appears late
    (concept drift)
  * imperfect labels: unreported fraud, false disputes, reporting delay,
    labels not yet known at snapshot time
  * data-quality problems a real ingest pipeline sees (duplicates, clock skew,
    IST-written-as-UTC bug, format variants, missing telemetry, unit bugs,
    malformed rows, digest mismatches, late arrivals)

Everything is fictional. No real people, accounts, addresses or devices.
Run:  python generate.py --out out --seed 20261221
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path

UTC = dt.timezone.utc
IST_OFFSET = 19800                                   # +05:30 in seconds
START_UTC = int(dt.datetime(2026, 6, 1, tzinfo=UTC).timestamp()) - IST_OFFSET  # 1 Jun 2026 00:00 IST
DAYS = 183                                           # through 30 Nov 2026 IST
SNAPSHOT_UTC = START_UTC + (DAYS + 7) * 86400        # labels known as of 7 days after the last event
REQUEST_TTL_S = 300
UPI_P2P_CAP_RUPEES = 100_000
DRIFT_DAY = 153                                      # 1 Nov 2026: new scam type appears

# Approximate synthetic festival windows (day offsets from 1 Jun 2026 IST)
FESTIVALS = [(87, 89, "raksha_bandhan"), (104, 107, "ganesh_chaturthi"),
             (132, 141, "navratri_dussehra"), (155, 162, "diwali")]

PERSONAS = {
    # weight, INR payments/day, INR median (rupees), log-sd, IST hour centre/sd,
    # P(has BTC wallet), BTC payments/day, BTC median (INR value), P(new recipient),
    # personal contacts, merchants, scam vulnerability
    "student":       dict(w=.18, rate=(0.6, 2.2), med=(60, 350),   sig=(0.6, 0.9), hour=(21.5, 3.0), p_btc=.12, btc_rate=(.02, .08), btc_med=(400, 2500),    p_new=(.08, .16), contacts=(6, 25), merchants=(4, 12), vul=1.2),
    "salaried":      dict(w=.30, rate=(0.5, 1.8), med=(250, 1400), sig=(0.6, 0.9), hour=(13.5, 4.0), p_btc=.25, btc_rate=(.03, .15), btc_med=(1500, 9000),   p_new=(.05, .12), contacts=(5, 18), merchants=(6, 18), vul=1.0),
    "gig_worker":    dict(w=.12, rate=(0.6, 2.0), med=(150, 900),  sig=(0.7, 1.0), hour=(15.0, 5.5), p_btc=.10, btc_rate=(.02, .08), btc_med=(800, 4000),   p_new=(.08, .18), contacts=(4, 14), merchants=(5, 14), vul=1.1),
    "small_trader":  dict(w=.12, rate=(2.0, 5.0), med=(700, 4500), sig=(0.7, 1.1), hour=(12.5, 3.5), p_btc=.08, btc_rate=(.02, .10), btc_med=(3000, 15000),  p_new=(.12, .25), contacts=(10, 30), merchants=(15, 50), vul=0.9),
    "senior":        dict(w=.10, rate=(0.1, 0.5), med=(400, 2500), sig=(0.5, 0.8), hour=(11.0, 2.5), p_btc=.02, btc_rate=(.01, .03), btc_med=(2000, 8000),   p_new=(.03, .07), contacts=(2, 6),  merchants=(3, 8),  vul=2.6),
    "crypto_trader": dict(w=.10, rate=(0.3, 1.0), med=(300, 2000), sig=(0.6, 0.9), hour=(23.0, 4.0), p_btc=1.0, btc_rate=(.4, 1.6),   btc_med=(4000, 60000),  p_new=(.06, .14), contacts=(4, 12), merchants=(4, 10), vul=0.8),
    "night_shift":   dict(w=.08, rate=(0.4, 1.4), med=(200, 1500), sig=(0.6, 0.9), hour=(3.0, 3.0),  p_btc=.20, btc_rate=(.03, .12), btc_med=(1500, 8000),   p_new=(.05, .12), contacts=(4, 14), merchants=(4, 12), vul=1.0),
}

SCAM_WEIGHTS = {  # relative frequency of each campaign type among victims
    "sim_swap_takeover": .12, "remote_access_scam": .14, "kyc_update_scam": .12,
    "collect_request_scam": .16, "investment_task_scam": .14, "lottery_fee_scam": .07,
    "family_misuse": .07, "crypto_drain": .08, "fake_trading_app": .10,
}
P_REPORT = {  # probability a victim/bank ever reports the campaign
    "sim_swap_takeover": .92, "remote_access_scam": .85, "kyc_update_scam": .80,
    "collect_request_scam": .55, "investment_task_scam": .60, "lottery_fee_scam": .45,
    "family_misuse": .15, "crypto_drain": .75, "fake_trading_app": .50, "mule_fanout": .70,
}


class Gen:
    def __init__(self, seed: int, n_senders: int, n_mule_senders: int):
        self.rng = random.Random(seed)
        self.n_senders, self.n_mule_senders = n_senders, n_mule_senders
        self.used_ids: set[str] = set()
        self.events: list[dict] = []
        self.accounts: list[dict] = []
        self.campaign_seq = 0
        self.btc_price = self._btc_price_walk()
        self.merchants = [self.new_id("P", 8) for _ in range(2500)]
        self.merchant_w = [1 / (i + 1) ** 0.9 for i in range(len(self.merchants))]
        self.exchanges = [self.new_id("B", 10) for _ in range(25)]          # shared exchange deposit addresses
        self.exchange_w = [1 / (i + 1) for i in range(len(self.exchanges))]
        # Mules use the same ID formats as everyone else: nothing in an ID reveals fraud.
        self.inr_mules = [self.new_id("P", 8) for _ in range(140)]
        self.btc_mules = [self.new_id("B", 10) for _ in range(45)]
        self.mule_w_inr = [1 / (i + 1) ** 0.7 for i in range(len(self.inr_mules))]
        self.mule_w_btc = [1 / (i + 1) ** 0.7 for i in range(len(self.btc_mules))]
        self.device_farm = [self.new_id("D", 8) for _ in range(6)]           # devices shared by mule accounts

    # ---------- helpers ----------
    def new_id(self, prefix: str, nhex: int) -> str:
        while True:
            v = f"{prefix}-{self.rng.getrandbits(4 * nhex):0{nhex}X}"
            if v not in self.used_ids:
                self.used_ids.add(v)
                return v

    def u(self, lo_hi):
        return self.rng.uniform(*lo_hi)

    def lognorm(self, median, sigma):
        return median * math.exp(self.rng.gauss(0, sigma))

    def _btc_price_walk(self):
        p, out = 8_000_000.0, []                     # synthetic INR per BTC
        for _ in range(DAYS + 10):
            out.append(p)
            p *= math.exp(self.rng.gauss(0.0005, 0.03))
        return out

    def ist_time(self, day: int, hour: float) -> int:
        return START_UTC + day * 86400 + int((hour % 24) * 3600) + self.rng.randint(0, 59)

    def festival(self, day: int):
        for a, b, name in FESTIVALS:
            if a <= day <= b:
                return name
        return None

    def round_bias(self, rupees: float, p: float) -> float:
        if rupees < 20 or self.rng.random() > p:
            return rupees
        step = 10 ** math.floor(math.log10(rupees))
        step = step / 2 if self.rng.random() < 0.5 else step
        return max(step, round(rupees / step) * step)

    def inr_minor(self, rupees: float, p_round: float = .35) -> int:
        r = min(self.round_bias(rupees, p_round), UPI_P2P_CAP_RUPEES)
        paise = self.rng.randint(1, 99) if self.rng.random() < .12 else 0
        return max(100, int(round(r)) * 100 + paise)

    def btc_minor(self, inr_value: float, day: int) -> int:
        sats = inr_value / self.btc_price[day] * 1e8
        if self.rng.random() < .3:                   # people like 0.001 / 0.005 BTC style amounts
            sats = max(10_000, round(sats / 50_000) * 50_000)
        return max(1_000, int(sats))

    def hour_sample(self, p, shift=0.0):
        if self.rng.random() < .15:
            return self.rng.uniform(8, 23) + shift
        return self.rng.gauss(p["hour_c"], p["hour_sd"]) + shift

    # ---------- population ----------
    def make_sender(self, persona: str, split_hint=None, mule=False) -> dict:
        spec = PERSONAS.get(persona)
        sid = self.new_id("U", 6)
        if mule:
            open_day = self.rng.randint(10, DAYS - 15)
            p = dict(persona="mule", open_day=open_day)
        else:
            open_day = -self.rng.randint(30, 1800) if self.rng.random() < .85 else self.rng.randint(0, DAYS - 20)
            p = dict(persona=persona, open_day=open_day,
                     inr_rate=self.u(spec["rate"]), inr_med=self.u(spec["med"]), sig=self.u(spec["sig"]),
                     hour_c=spec["hour"][0] + self.rng.gauss(0, 1.5), hour_sd=spec["hour"][1],
                     has_btc=self.rng.random() < spec["p_btc"], btc_rate=self.u(spec["btc_rate"]),
                     btc_med=self.u(spec["btc_med"]), p_new=self.u(spec["p_new"]), vul=spec["vul"])
            p["contacts_inr"] = [self.new_id("P", 8) for _ in range(self.rng.randint(*spec["contacts"]))]
            p["merchants_inr"] = self.rng.choices(self.merchants, self.merchant_w, k=self.rng.randint(*spec["merchants"]))
            p["contacts_btc"] = [self.new_id("B", 10) for _ in range(self.rng.randint(1, 4))]
            p["exch_btc"] = self.rng.choices(self.exchanges, self.exchange_w, k=self.rng.randint(1, 3))
            p["landlord"] = self.new_id("P", 8) if persona in ("salaried", "night_shift", "gig_worker") and self.rng.random() < .65 else None
            p["rent"] = self.rng.uniform(6000, 32000)
            p["rent_dom"] = self.rng.randint(1, 7)
            p["devices"] = [(min(open_day, 0), self.new_id("D", 8))]          # (from_day, device)
            p["secondary"] = self.new_id("D", 8) if self.rng.random() < .25 else None
        p.update(sender_id=sid, kyc=("min" if (mule and self.rng.random() < .6) or self.rng.random() < .15 else "full"))
        p["old_app"] = self.rng.random() < .04       # old app version: device telemetry often missing
        p["clock_skew_s"] = self.rng.randint(-900, 10800) if self.rng.random() < .02 else 0
        p["channel"] = self.rng.choices(["android", "ios", "web"], [.78, .15, .07])[0]
        return p

    def device_on(self, p, day):
        dev = p["devices"][0][1]
        for d0, dv in p["devices"]:
            if day >= d0:
                dev = dv
        if p["secondary"] and self.rng.random() < .08:
            return p["secondary"]
        return dev

    def pick_recipient(self, p, asset, day, p_new_mult=1.0):
        if asset == "INR":
            if self.rng.random() < min(.8, p["p_new"] * p_new_mult):
                if self.rng.random() < .5:
                    r = self.rng.choices(self.merchants, self.merchant_w)[0]
                else:
                    r = self.new_id("P", 8)
                    p["contacts_inr"].append(r)      # new contacts become regular sometimes
                return r
            pool = p["contacts_inr"] + p["merchants_inr"]
            w = [1 / (i + 1) ** 0.8 for i in range(len(pool))]
            return self.rng.choices(pool, w)[0]
        if self.rng.random() < min(.8, p["p_new"] * p_new_mult * .7):
            return self.new_id("B", 10)
        pool = p["exch_btc"] + p["contacts_btc"]
        return self.rng.choices(pool, [3] * len(p["exch_btc"]) + [1] * len(p["contacts_btc"]))[0]

    def add(self, p, t, asset, amount, recipient, device, scenario, label, campaign=None):
        self.events.append(dict(sender=p["sender_id"], t=int(t), asset=asset, amount=int(amount),
                                recipient=recipient, device=device, scenario=scenario,
                                label_true=label, campaign=campaign, persona=p["persona"]))

    # ---------- legitimate behaviour ----------
    def simulate_normal(self, p):
        first = max(0, p["open_day"])
        # life events
        travel = None
        if self.rng.random() < .10:
            d = self.rng.randint(first, DAYS - 10)
            travel = (d, d + self.rng.randint(4, 14), self.rng.choice([-5.5, -4.5, -3.5, 3.5, 8.0, 10.5]))
        if self.rng.random() < .22:                  # phone change
            p["devices"].append((self.rng.randint(first + 1, DAYS - 1), self.new_id("D", 8)))
        if self.rng.random() < .08:                  # app reinstall resets device id
            p["devices"].append((self.rng.randint(first + 1, DAYS - 1), self.new_id("D", 8)))
        p["devices"].sort()
        big_days = set(self.rng.sample(range(first, DAYS), k=min(2, DAYS - first))) if self.rng.random() < .18 else set()
        typo_day = self.rng.randint(first, DAYS - 1) if self.rng.random() < .04 else None

        for day in range(first, DAYS):
            fest = self.festival(day)
            wd = (day + 0) % 7                       # 1 Jun 2026 is a Monday
            on_trip = travel and travel[0] <= day <= travel[1]
            shift = travel[2] if on_trip else 0.0
            rate_mult = (1.6 if fest else 1.0) * (1.15 if wd >= 5 else 1.0)
            p_new_mult = (2.5 if fest else 1.0) * (3.0 if on_trip else 1.0)
            amt_mult = (1.4 if fest else 1.0) * (1.5 if on_trip else 1.0)
            # salary days: more and larger INR payments
            dom = (dt.date(2026, 6, 1) + dt.timedelta(days=day)).day
            if dom <= 4:
                rate_mult *= 1.3; amt_mult *= 1.2

            for asset, rate in (("INR", p["inr_rate"]), ("BTC", p["btc_rate"] if p["has_btc"] else 0.0)):
                n = self._poisson(rate * rate_mult)
                for _ in range(n):
                    t = self.ist_time(day, self.hour_sample(p, shift))
                    rec = self.pick_recipient(p, asset, day, p_new_mult)
                    dev = self.device_on(p, day)
                    if asset == "INR":
                        amt = self.inr_minor(self.lognorm(p["inr_med"], p["sig"]) * amt_mult)
                    else:
                        amt = self.btc_minor(self.lognorm(p["btc_med"], p["sig"] + .2) * amt_mult, day)
                    scen = "festival_spend" if fest else ("travel" if on_trip else "routine")
                    self.add(p, t, asset, amt, rec, dev, scen, 0)

            # rent on day 1-7 of the month
            if p["landlord"] and dom == p["rent_dom"] and self.rng.random() < .9:
                t = self.ist_time(day, self.rng.gauss(10, 2))
                self.add(p, t, "INR", self.inr_minor(p["rent"], .9), p["landlord"], self.device_on(p, day), "rent", 0)
            # bill split: 2-4 quick payments to friends
            if p["persona"] in ("student", "salaried") and self.rng.random() < .02:
                t0 = self.ist_time(day, self.rng.uniform(19, 23))
                for j in range(self.rng.randint(2, 4)):
                    self.add(p, t0 + j * self.rng.randint(20, 240), "INR",
                             self.inr_minor(self.lognorm(p["inr_med"], .4)), self.rng.choice(p["contacts_inr"]),
                             self.device_on(p, day), "bill_split", 0)
            # big legitimate purchase / medical / wedding
            if day in big_days:
                asset = "BTC" if p["has_btc"] and self.rng.random() < .25 else "INR"
                rec = self.new_id("P" if asset == "INR" else "B", 8 if asset == "INR" else 10) if self.rng.random() < .5 \
                    else self.pick_recipient(p, asset, day)
                mult = self.rng.uniform(5, 25)
                amt = self.inr_minor(p["inr_med"] * mult, .8) if asset == "INR" else self.btc_minor(p["btc_med"] * mult, day)
                self.add(p, self.ist_time(day, self.rng.gauss(13, 3)), asset, amt, rec, self.device_on(p, day), "legit_large", 0)
            # fat-finger typo: 10x to a known recipient, then the intended amount
            if day == typo_day:
                rec = self.rng.choice(p["contacts_inr"])
                base = self.lognorm(p["inr_med"], .3)
                t = self.ist_time(day, self.hour_sample(p))
                self.add(p, t, "INR", self.inr_minor(base * 10, 1.0), rec, self.device_on(p, day), "typo_10x", 0)
                if self.rng.random() < .6:
                    self.add(p, t + self.rng.randint(60, 900), "INR", self.inr_minor(base, 1.0), rec,
                             self.device_on(p, day), "routine", 0)

    def _poisson(self, lam):
        if lam <= 0:
            return 0
        L, k, prod = math.exp(-lam), 0, self.rng.random()
        while prod > L:
            k += 1
            prod *= self.rng.random()
        return k

    # ---------- fraud ----------
    def mule(self, asset):
        if asset == "INR":
            return self.rng.choices(self.inr_mules, self.mule_w_inr)[0]
        return self.rng.choices(self.btc_mules, self.mule_w_btc)[0]

    def simulate_scam(self, p):
        first = max(0, p["open_day"])
        options = dict(SCAM_WEIGHTS)
        if not p["has_btc"]:
            options.pop("crypto_drain")
        kind = self.rng.choices(list(options), list(options.values()))[0]
        if kind == "fake_trading_app":
            day = self.rng.randint(max(first, DRIFT_DAY), DAYS - 4)
        else:
            lo = first + (self.rng.randint(0, 6) if self.rng.random() < .1 else 7)
            if lo >= DAYS - 4:
                return
            day = self.rng.randint(lo, DAYS - 4)
        self.campaign_seq += 1
        cid = f"CMP-{self.campaign_seq:05d}"
        asset = "BTC" if (p["has_btc"] and (kind == "crypto_drain" or self.rng.random() < .25)) else "INR"
        own = self.device_on(p, day)
        med_inr = p["inr_med"] if asset == "INR" else p["btc_med"]

        def amt(rupees, round_p=.35):
            return self.inr_minor(rupees, round_p) if asset == "INR" else self.btc_minor(rupees, min(day, DAYS - 1))

        if kind == "sim_swap_takeover":
            dev = self.new_id("D", 8)                # attacker phone after SIM swap
            t = self.ist_time(day, self.rng.uniform(0.5, 4.5))
            if self.rng.random() < .3:               # tiny test transfer first
                self.add(p, t, asset, amt(self.rng.choice([1, 2, 5, 10]), 1.0), self.mule(asset), dev, kind, 1, cid)
                t += self.rng.randint(60, 300)
            mules = [self.mule(asset) for _ in range(self.rng.randint(1, 3))]
            a = max(med_inr * 6, 5000) * self.rng.uniform(.6, 1.6)
            for _ in range(self.rng.randint(2, 6)):
                self.add(p, t, asset, amt(a), self.rng.choice(mules), dev, kind, 1, cid)
                t += self.rng.randint(45, 480); a *= self.rng.uniform(.9, 1.6)
        elif kind == "remote_access_scam":
            t = self.ist_time(day, self.rng.uniform(10, 18))
            mules = [self.mule(asset) for _ in range(self.rng.randint(1, 2))]
            for _ in range(self.rng.randint(2, 5)):
                self.add(p, t, asset, amt(med_inr * self.rng.uniform(6, 35)), self.rng.choice(mules), own, kind, 1, cid)
                t += self.rng.randint(120, 900)
        elif kind == "kyc_update_scam":
            t = self.ist_time(day, self.rng.uniform(10, 19))
            m = self.mule(asset)
            for _ in range(self.rng.randint(1, 2)):
                self.add(p, t, asset, amt(med_inr * self.rng.uniform(4, 30)), m, own, kind, 1, cid)
                t += self.rng.randint(300, 2400)
        elif kind == "collect_request_scam":
            t = self.ist_time(day, self.rng.uniform(11, 21))
            m = self.mule(asset)
            for _ in range(self.rng.randint(1, 3)):
                self.add(p, t, asset, amt(self.rng.choice([500, 1000, 2000, 2500, 5000, 10000]), 1.0), m, own, kind, 1, cid)
                t += self.rng.randint(60, 1200)
        elif kind == "investment_task_scam":
            mules = [self.mule(asset) for _ in range(self.rng.randint(1, 2))]
            a, d = self.rng.uniform(200, 1000), day
            for _ in range(self.rng.randint(4, 10)):
                if d >= DAYS:
                    break
                self.add(p, self.ist_time(d, self.hour_sample(p)), asset, amt(a), self.rng.choice(mules),
                         self.device_on(p, d), kind, 1, cid)
                d += self.rng.randint(1, 4); a = min(a * self.rng.uniform(1.3, 2.2), 200_000)
        elif kind == "lottery_fee_scam":
            m, d = self.mule(asset), day
            for fee in sorted(self.rng.sample([999, 1499, 2499, 2999, 4999, 7499, 9999], k=self.rng.randint(2, 5))):
                if d >= DAYS:
                    break
                self.add(p, self.ist_time(d, self.rng.uniform(10, 20)), asset, amt(fee, 0.0), m, self.device_on(p, d), kind, 1, cid)
                d += self.rng.randint(0, 2)
        elif kind == "family_misuse":
            dev = p["secondary"] or own
            target = self.new_id("P", 8) if asset == "INR" else self.new_id("B", 10)
            d = day
            for _ in range(self.rng.randint(1, 4)):
                if d >= DAYS:
                    break
                self.add(p, self.ist_time(d, self.hour_sample(p)), asset, amt(med_inr * self.rng.uniform(1, 3)),
                         target, dev, kind, 1, cid)
                d += self.rng.randint(2, 12)
        elif kind == "crypto_drain":
            dev, t = self.new_id("D", 8), self.ist_time(day, self.rng.uniform(0, 5))
            for _ in range(self.rng.randint(1, 2)):
                self.add(p, t, "BTC", self.btc_minor(p["btc_med"] * self.rng.uniform(10, 50), day), self.mule("BTC"), dev, kind, 1, cid)
                t += self.rng.randint(60, 600)
        elif kind == "fake_trading_app":
            d = day
            for _ in range(self.rng.randint(3, 8)):
                self.add(p, self.ist_time(d, self.rng.uniform(10, 21)), asset, amt(self.rng.uniform(1000, 20000)),
                         self.mule(asset), own, kind, 1, cid)       # rotating recipients
                d = min(DAYS - 1, d + self.rng.choice([0, 0, 1]))

    def simulate_mule_sender(self, p):
        cid = f"CMP-M{self.rng.getrandbits(20):05X}"
        dev = self.rng.choice(self.device_farm)
        d0 = p["open_day"]
        for d in range(d0, min(DAYS, d0 + self.rng.randint(1, 7))):
            for _ in range(self.rng.randint(3, 15)):
                asset = "BTC" if self.rng.random() < .15 else "INR"
                rec = self.new_id("P", 8) if asset == "INR" else self.new_id("B", 10)
                rupees = self.rng.uniform(2000, 50000)
                a = self.inr_minor(rupees, .4) if asset == "INR" else self.btc_minor(rupees, d)
                self.add(p, self.ist_time(d, self.rng.uniform(0, 24)), asset, a, rec, dev, "mule_fanout", 1, cid)

    # ---------- run ----------
    def build(self):
        names, weights = list(PERSONAS), [PERSONAS[k]["w"] for k in PERSONAS]
        people = [self.make_sender(self.rng.choices(names, weights)[0]) for _ in range(self.n_senders)]
        # households: 10% of people share a family phone as their secondary device
        for i in range(0, int(len(people) * .10), 3):
            fam = people[i:i + self.rng.randint(2, 3)]
            shared = self.new_id("D", 8)
            for q in fam:
                q["secondary"] = shared
        for p in people:
            self.simulate_normal(p)
            if self.rng.random() < .16 * p["vul"]:          # elevated victim rate so evaluation has enough cases
                self.simulate_scam(p)
        mules = [self.make_sender("salaried", mule=True) for _ in range(self.n_mule_senders)]
        for p in mules:
            self.simulate_mule_sender(p)
        self.accounts = people + mules
        self.events.sort(key=lambda e: (e["t"], e["sender"]))


def iso_z(t: int) -> str:
    return dt.datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def digest(fields: dict) -> str:
    keys = ["tx_id", "request_id", "asset", "amount_minor", "sender_id", "recipient_id",
            "device_id", "session_id", "created_at_utc", "expires_at_utc"]
    canon = json.dumps({k: str(fields[k]) for k in keys}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


def assign_splits(rng, accounts):
    by_persona = defaultdict(list)
    for a in accounts:
        by_persona[a["persona"]].append(a)
    for group in by_persona.values():
        rng.shuffle(group)
        n = len(group)
        for i, a in enumerate(group):
            a["split"] = "train" if i < .6 * n else ("val" if i < .8 * n else "test")


def write_all(g: Gen, out: Path):
    rng = random.Random(g.rng.random())
    out.mkdir(parents=True, exist_ok=True)
    acc = {a["sender_id"]: a for a in g.accounts}
    assign_splits(rng, g.accounts)

    # sessions: new session after 30 min idle or a device change
    last = {}
    for e in g.events:
        s = last.get(e["sender"])
        if s is None or e["t"] - s[0] > 1800 or e["device"] != s[1] or rng.random() < .01:
            sess = g.new_id("SESS", 8)
        else:
            sess = s[2]
        last[e["sender"]] = (e["t"], e["device"], sess)
        e["session"] = sess
        e["tx_id"] = g.new_id("TX", 12)
        e["request_id"] = g.new_id("RQ", 12)

    # labels: campaign-level reporting, delay, censoring at snapshot, false disputes
    camp_events = defaultdict(list)
    for e in g.events:
        if e["campaign"]:
            camp_events[e["campaign"]].append(e)
    for e in g.events:
        e["label"], e["label_source"], e["reported_at"] = 0, "none", ""
    for cid, evs in camp_events.items():
        kind = evs[0]["scenario"]
        if rng.random() > P_REPORT[kind]:
            continue
        rep_t = max(x["t"] for x in evs) + int(86400 * min(60, math.exp(rng.gauss(math.log(3), 1.2))))
        src = "bank_review" if kind == "mule_fanout" else "victim_report"
        for x in evs:
            if rng.random() < .92:
                if rep_t <= SNAPSHOT_UTC:
                    x["label"], x["label_source"], x["reported_at"] = 1, src, iso_z(rep_t)
                else:
                    x["label_source"] = "not_yet_reported"
    for e in g.events:
        if e["label_true"] == 0:
            p_dispute = .03 if e["scenario"] in ("typo_10x", "legit_large") else .0007
            if e["asset"] == "INR" and rng.random() < p_dispute:     # BTC transfers cannot be disputed
                e["label"], e["label_source"] = 1, "customer_dispute"
                e["reported_at"] = iso_z(e["t"] + rng.randint(1, 20) * 86400)

    # build raw rows with data-quality problems
    rows, issues_log = [], Counter()
    for e in g.events:
        a = acc[e["sender"]]
        issues = []
        client_t = e["t"] + a["clock_skew_s"]
        if a["clock_skew_s"]:
            issues.append("client_clock_skew")
        created = iso_z(client_t)
        expires = iso_z(client_t + REQUEST_TTL_S)
        r = rng.random()
        if r < .010:
            created = iso_z(client_t + IST_OFFSET); expires = iso_z(client_t + IST_OFFSET + REQUEST_TTL_S)
            issues.append("ist_written_as_utc")
        elif r < .013:
            created = dt.datetime.fromtimestamp(client_t, dt.timezone(dt.timedelta(seconds=IST_OFFSET))).isoformat()
            issues.append("ist_offset_format")
        elif r < .015:
            created = created.rstrip("Z"); issues.append("naive_timestamp")
        elif r < .016:
            created = str(client_t * 1000); issues.append("epoch_millis")
        device = e["device"]
        if (a["old_app"] and rng.random() < .6) or rng.random() < .004:
            device = ""; issues.append("missing_device")
        session = e["session"] if rng.random() > .007 else ""
        if not session:
            issues.append("missing_session")
        row = dict(tx_id=e["tx_id"], request_id=e["request_id"], asset=e["asset"], amount_minor=e["amount"],
                   sender_id=e["sender"], recipient_id=e["recipient"], device_id=device, session_id=session,
                   created_at_utc=created, expires_at_utc=expires)
        if rng.random() < .0002:
            row["expires_at_utc"] = iso_z(client_t - 60); issues.append("expires_before_created")
        row["request_digest"] = digest(row)
        r = rng.random()
        if r < .0005:
            row["amount_minor"] = int(row["amount_minor"]) + rng.choice([100, 1000, 100000])
            issues.append("digest_mismatch_tampered")
        elif r < .0010:
            row["amount_minor"] = max(1, int(row["amount_minor"]) // 100); issues.append("unit_bug_major_units")
        elif r < .0013:
            row["amount_minor"] = f"{int(row['amount_minor']) / 100:.2f}"; issues.append("decimal_amount_string")
        elif r < .0015:
            row["amount_minor"] = rng.choice([0, -int(row["amount_minor"])]); issues.append("non_positive_amount")
        elif r < .0018:
            row["recipient_id"] = ""; issues.append("missing_recipient")
        elif r < .0028:
            row["asset"] = row["asset"].lower(); issues.append("lowercase_asset")
        latency = rng.uniform(.2, 3.0)
        if rng.random() < .005:
            latency += rng.uniform(300, 6 * 3600); issues.append("late_arrival_offline_queue")
        version = "3.9.1" if a["old_app"] else rng.choice(["4.2.0", "4.2.1", "4.3.0"])
        meta = dict(received=e["t"] + latency, app_version=version, channel=a["channel"])
        rows.append((row, meta, e, issues))
        if rng.random() < .006:                    # network retry: same request re-sent
            meta2 = dict(meta, received=meta["received"] + rng.uniform(1, 30))
            rows.append((dict(row), meta2, e, issues + ["duplicate_retry"]))
        for i in issues:
            issues_log[i] += 1
    issues_log["duplicate_retry"] = sum(1 for r in rows if "duplicate_retry" in r[3])
    rows.sort(key=lambda r: r[1]["received"])

    cols = ["tx_id", "request_id", "asset", "amount_minor", "sender_id", "recipient_id", "device_id",
            "session_id", "created_at_utc", "expires_at_utc", "request_digest"]
    with open(out / "requests.csv", "w", newline="") as f1, open(out / "receipts.csv", "w", newline="") as f2, \
            open(out / "ground_truth_hidden.csv", "w", newline="") as f3:
        w1 = csv.DictWriter(f1, cols); w1.writeheader()
        w2 = csv.writer(f2); w2.writerow(["ingest_seq", "tx_id", "request_id", "received_at_utc", "app_version", "channel"])
        w3 = csv.writer(f3); w3.writerow(["ingest_seq", "tx_id", "true_label", "scenario", "campaign_id", "persona", "data_issues"])
        for seq, (row, meta, e, issues) in enumerate(rows, 1):
            w1.writerow(row)
            rec = dt.datetime.fromtimestamp(meta["received"], UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            w2.writerow([seq, row["tx_id"], row["request_id"], rec, meta["app_version"], meta["channel"]])
            w3.writerow([seq, row["tx_id"], e["label_true"], e["scenario"], e["campaign"] or "", e["persona"], ";".join(issues)])

    with open(out / "labels.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["tx_id", "label", "label_source", "reported_at_utc"])
        for e in g.events:
            w.writerow([e["tx_id"], e["label"], e["label_source"], e["reported_at"]])
    with open(out / "accounts.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["sender_id", "opened_at_utc", "kyc_level", "has_btc_wallet", "split"])
        for a in g.accounts:
            w.writerow([a["sender_id"], iso_z(START_UTC + a["open_day"] * 86400 + 36000), a["kyc"],
                        int(bool(a.get("has_btc", a["persona"] == "mule"))), a["split"]])

    true_pos = sum(e["label_true"] for e in g.events)
    obs_pos = sum(e["label"] for e in g.events)
    report = {
        "seed_note": "regenerate with the same --seed for identical output",
        "period_ist": "2026-06-01 to 2026-11-30", "label_snapshot_utc": iso_z(SNAPSHOT_UTC),
        "senders": len(g.accounts), "mule_senders": sum(a["persona"] == "mule" for a in g.accounts),
        "unique_transactions": len(g.events), "raw_rows_including_duplicates": len(rows),
        "assets": dict(Counter(e["asset"] for e in g.events)),
        "true_fraud_transactions": true_pos, "true_fraud_rate": round(true_pos / len(g.events), 5),
        "observed_label_1": obs_pos, "observed_label_rate": round(obs_pos / len(g.events), 5),
        "fraud_never_labelled": sum(1 for e in g.events if e["label_true"] == 1 and e["label"] == 0),
        "legit_labelled_as_fraud": sum(1 for e in g.events if e["label_true"] == 0 and e["label"] == 1),
        "label_sources": dict(Counter(e["label_source"] for e in g.events)),
        "scenarios": dict(Counter(e["scenario"] for e in g.events).most_common()),
        "fraud_campaigns": len(camp_events),
        "data_issues_rows": dict(issues_log.most_common()),
        "splits_senders": dict(Counter(a["split"] for a in g.accounts)),
    }
    (out / "quality_report.json").write_text(json.dumps(report, indent=2))
    return report


def write_demo(out: Path, seed: int):
    """Fixed history for the brief's demo account plus the four fixtures T-001..T-004."""
    rng = random.Random(seed + 7)
    end = START_UTC + DAYS * 86400
    rows, t = [], end - 60 * 86400
    sess = 0
    while t < end - 86400:
        t += rng.randint(30_000, 110_000)
        day_start = t - ((t + IST_OFFSET) % 86400)
        t = day_start + int(rng.uniform(10, 21) * 3600)
        asset = "BTC" if rng.random() < .4 else "INR"
        if asset == "BTC":
            amt, rec = rng.choice([50_000, 80_000, 100_000, 120_000, 150_000, 200_000]), rng.choice(["B-001", "B-001", "B-002"])
        else:
            amt, rec = rng.randint(150, 900) * 100, rng.choice(["P-001", "P-001", "P-002", "P-003"])
        sess += 1
        r = dict(tx_id=f"H-{len(rows)+1:04d}", request_id=f"RQ-H{len(rows)+1:04d}", asset=asset, amount_minor=amt,
                 sender_id="U-001", recipient_id=rec, device_id="D-001", session_id=f"SESS-H{sess:04d}",
                 created_at_utc=iso_z(t), expires_at_utc=iso_z(t + REQUEST_TTL_S))
        r["request_digest"] = digest(r)
        rows.append(r)
    with open(out / "demo_history.csv", "w", newline="") as f:
        w = csv.DictWriter(f, list(rows[0])); w.writeheader(); w.writerows(rows)
    now = end + 3600
    fx = []
    for tx, asset, amt, rec, dev, sess_id, note in [
        ("T-001", "BTC", 100_000, "B-001", "D-001", "SESS-DEMO-1", "normal: 0.001 BTC to known B-001; start 0.070 BTC -> 0.069"),
        ("T-002", "INR", 50_000, "P-001", "D-001", "SESS-DEMO-1", "normal: INR 500 to known P-001; start INR 10,000 -> 9,500"),
        ("T-003", "BTC", 5_000_000, "C-001", "D-009", "SESS-DEMO-9", "suspicious: new device D-009, unfamiliar C-001, 0.05 BTC vs 0.01 BTC ceiling"),
        ("T-004", "INR", 700_000, "P-777", "D-001", "SESS-DEMO-2", "suspicious: new session, unfamiliar recipient, INR 7,000 vs INR 5,000 ceiling"),
    ]:
        now += 120
        r = dict(tx_id=tx, request_id=f"RQ-{tx}", asset=asset, amount_minor=amt, sender_id="U-001", recipient_id=rec,
                 device_id=dev, session_id=sess_id, created_at_utc=iso_z(now), expires_at_utc=iso_z(now + REQUEST_TTL_S))
        r["request_digest"] = digest(r)
        r["note"] = note
        fx.append(r)
    (out / "demo_fixtures.json").write_text(json.dumps(
        {"account": "U-001", "starting_balances_minor": {"BTC": 7_000_000, "INR": 1_000_000},
         "known_recipients": ["B-001", "B-002", "P-001", "P-002", "P-003"], "known_device": "D-001",
         "fixtures": fx}, indent=2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="out")
    ap.add_argument("--seed", type=int, default=20261221)
    ap.add_argument("--senders", type=int, default=1200)
    ap.add_argument("--mule-senders", type=int, default=40)
    a = ap.parse_args()
    g = Gen(a.seed, a.senders, a.mule_senders)
    g.build()
    rep = write_all(g, Path(a.out))
    write_demo(Path(a.out), a.seed)
    print(json.dumps({k: rep[k] for k in ("unique_transactions", "raw_rows_including_duplicates",
                                          "true_fraud_rate", "observed_label_rate", "fraud_never_labelled",
                                          "legit_labelled_as_fraud")}, indent=2))


if __name__ == "__main__":
    main()
