# VAJRA synthetic payment-request dataset — v1

Fictional BTC/INR wallet payments for training and testing the VAJRA AI risk model.
Every person, account, device and recipient is invented; no real data was used.

## Files (`out/`)

| File | Rows | What it is |
|---|---|---|
| `requests.csv` | 373,219 | Raw payment requests **in exact VAJRA protocol shape**, in the order the bridge received them. Includes retries and bad rows on purpose. |
| `receipts.csv` | 373,219 | Server-side receipt for each row above (same order): `ingest_seq`, `received_at_utc` (trusted server clock), `app_version`, `channel`. |
| `labels.csv` | 370,968 | One row per unique `tx_id`: observed `label`, `label_source`, `reported_at_utc`. **Noisy, like real labels.** |
| `accounts.csv` | 1,240 | `sender_id`, `opened_at_utc`, `kyc_level`, `has_btc_wallet`, `split` (account-disjoint 60/20/20). |
| `ground_truth_hidden.csv` | 373,219 | True label, scenario, campaign, persona and injected data issues per row. **For analysis only. Never use as model input or for training.** |
| `demo_history.csv`, `demo_fixtures.json` | 66 / 4 | Fixed history for demo account U-001 and the brief's fixtures T-001 to T-004. |
| `quality_report.json` | — | Counts of everything injected. |

`requests.csv` columns: `tx_id, request_id, asset, amount_minor, sender_id, recipient_id, device_id, session_id, created_at_utc, expires_at_utc, request_digest`.
`request_digest` = SHA-256 of canonical JSON (sorted keys, no spaces, all values as strings) over the first ten fields.

## Population (6 months, 1 Jun to 30 Nov 2026 IST)

- 1,200 ordinary users across 7 personas: student, salaried, gig worker, small trader, senior, crypto trader, night-shift. Each has their own amounts, active hours, rate, favourite recipients and P(new recipient).
- 40 mule accounts: opened during the period, short-lived, sharing a small pool of "device farm" phones, fanning money out to many new recipients.
- About 10% of users share a family phone with a household member.
- INR amounts lean towards round numbers and are capped at ₹1,00,000. BTC amounts follow a synthetic BTC/INR price walk, so the same rupee intent gives different satoshi amounts over time.
- Seasonality: salary days (1st to 4th of the month), weekends, and approximate festival windows (Raksha Bandhan, Ganesh Chaturthi, Navratri/Dussehra, Diwali). Festival days have more payments, bigger amounts and more new recipients.

## Legitimate behaviour that looks suspicious (label 0)

Phone change or app reinstall (new device), travel (shifted hours, new recipients, bigger amounts), big purchase, medical or wedding payment (5–25× usual), typing 10× the intended amount, monthly rent (large, regular), bill-split bursts, festival gifting to many new people, accounts opened mid-period (cold start).

## Fraud campaigns (true label 1)

| Scenario | Pattern | Hard because |
|---|---|---|
| `sim_swap_takeover` | Attacker's new device, 00:30–04:30 IST, sometimes a ₹1–10 test transfer, then 2–6 escalating transfers to mules within minutes | Mostly easy |
| `remote_access_scam` | Victim's own phone during the day, 2–5 large transfers to 1–2 mules within ~40 min | Familiar device and hours |
| `kyc_update_scam` | Own phone, 1–2 large transfers to a new recipient | Looks like a big legitimate payment |
| `collect_request_scam` | 1–3 round-number payments (₹500–₹10,000) to one mule | Small, normal hours |
| `investment_task_scam` | 4–10 payments over weeks to the same mule, growing from ~₹500 to large | Recipient becomes "known" after the first payment |
| `lottery_fee_scam` | 2–5 "fees" like ₹999, ₹2,499 to one mule | Small, spread over days |
| `family_misuse` | Family member on a shared phone, 1–3× usual amounts | Close to undetectable |
| `crypto_drain` | New device, night, large BTC transfer to a BTC mule | Rare |
| `fake_trading_app` | **Only from 1 Nov 2026 (concept drift)**; own phone, 3–8 payments to rotating mules | Not present early in the data |
| `mule_fanout` | Mule accounts: 3–15 transfers a day to new recipients, round the clock | Cold-start accounts |

Mule recipients are **shared across victims** and use the **same ID formats** as everyone else, so no ID gives the label away.

The fraud rate (0.56% of transactions) is deliberately higher than in real life, so that the test split has enough cases to measure.

## Label noise (what you train on is not the truth)

- **Unreported fraud:** each campaign is reported with a scenario-specific probability (sim swap 92% ... family misuse 15%), and even reported campaigns miss ~8% of their transactions. 720 fraud transactions are never labelled.
- **False disputes:** 236 legitimate INR payments are labelled fraud by `customer_dispute`, mostly typo and big-purchase payments. BTC transfers cannot be disputed.
- **Reporting delay:** reports arrive days to weeks later (`reported_at_utc`). Labels are a snapshot as of 2026-12-07; anything reported after that is still 0 (`not_yet_reported`).

## Data-quality problems (rows in `requests.csv`)

| Issue | Rows | What your ingest should do |
|---|---|---|
| `missing_device` | 11,735 | Treat as unknown, not as a new device |
| `client_clock_skew` | 7,619 | Order events by `received_at_utc`, not the client's `created_at_utc` |
| `ist_written_as_utc` | 3,750 | IST time with a `Z` suffix (off by +5:30). Same fix: trust receipt time |
| `missing_session` | 2,646 | Allow, flag |
| `duplicate_retry` | 2,251 | Same `tx_id` sent twice: process once (idempotency) |
| `late_arrival_offline_queue` | 1,916 | Arrives minutes to hours late; may already be expired |
| `ist_offset_format` / `naive_timestamp` / `epoch_millis` | 1,119 / 706 / 371 | Parse strictly or reject; don't guess silently |
| `lowercase_asset` | 365 | Schema validation (control 02) |
| `unit_bug_major_units` | 216 | Rupees sent instead of paise; digest fails |
| `digest_mismatch_tampered` | 178 | Amount changed after signing; digest fails, so reject |
| `missing_recipient`, `decimal_amount_string`, `non_positive_amount`, `expires_before_created` | 110 / 108 / 86 / 89 | Reject |

Every row whose fields were altered fails digest verification, and every unaltered row passes (checked by `check_dataset.py`).

## Splits

`accounts.csv` assigns each sender to train/val/test (60/20/20, stratified by persona). Split by **sender**, never by row.
For a drift test, train on events before 1 Nov and test on November, when `fake_trading_app` appears.
Mule recipients appear across splits by design (real mules hit many victims). If you build recipient-reputation features, compute them from training data only.

## Difficulty check (`difficulty_check.py`, seed 20261221)

Clean → strict-prior features (event time = receipt time) → per-asset Isolation Forest trained on train-split rows with observed label 0 → 5% FPR cutoff chosen on validation → test once.

| Asset | Test AP (true labels) | Test AP (observed labels) | Amount-only AP | Recall at cutoff | Test FPR | Base rate |
|---|---|---|---|---|---|---|
| INR | 0.254 | 0.118 | 0.025 | 75.7% | 5.3% | 0.62% |
| BTC | 0.141 | 0.095 | 0.011 | 58.7% | 6.3% | 0.99% |

By scenario: sim swap 92%, mule fan-out 90%, remote access 67%, KYC 50%, fake trading app 38%, family misuse 17%, investment 8%, lottery 0%.
Some test counts are small (e.g. only 2 collect-request transactions), so per-scenario figures are rough.
A supervised reference model trained on the noisy labels reaches AP 0.65 (INR) / 0.42 (BTC), which shows how much signal is in the data beyond what the unsupervised model finds.

## Regenerate

```bash
python generate.py --out out --seed 20261221      # ~20 s; same seed = byte-identical files
python check_dataset.py out
python difficulty_check.py out                    # ~1 min
```
Options: `--senders`, `--mule-senders`, `--seed`.

## Limits

- Synthetic. Results show the model recovers the simulator's patterns, not real-world fraud rates.
- Festival dates are approximate. Scam patterns are simplified from public descriptions of common Indian payment scams.
- Recipient-side behaviour (what mules receive) is not simulated; only senders are.
