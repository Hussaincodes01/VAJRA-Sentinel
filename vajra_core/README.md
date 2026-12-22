# VAJRA AI Core

Decides whether a VAJRA Pay payment may be debited, and keeps a tamper-evident case for every decision. Runs locally and offline (Python 3.12, FastAPI, SQLite, scikit-learn, LightGBM, NetworkX). The data is synthetic and no real money moves.

**The one rule for VAJRA Pay:** debit only on a signed, unexpired `ALLOW`. `HOLD`, `DENY`, an error or a timeout means no debit.

## Run it

```
python3.12 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r ../requirements.txt
pytest -q                          # 59 tests, about half a minute
uvicorn vajra_ai_app:app --host 127.0.0.1 --port 8000
python demo.py                     # in a second terminal, same venv
```

The trained model is included. Sending `demo_fixtures.json` as it is to a live server returns `DENY` with `REQUEST_EXPIRED`, because the fixtures are dated 30 Nov 2026; `demo.py` re-dates them to now.

## How a decision is made

1. **Clean.** Asset, amount and timestamps are normalised. Every problem is recorded as a flag before anything is repaired.
2. **Measure.** The payment is compared with this sender's earlier payments (speed, amount, new recipient, device or session) and with the graph of who shares devices and recipients. Only earlier payments count.
3. **Score.** IsolationForest says how unusual it looks, and LightGBM combines that with everything else. The score is 0–100 and 50 is the HOLD line. It ranks payments; it is not a fraud probability.
4. **Apply the rules.** Any DENY rule gives `DENY`; otherwise any HOLD rule gives `HOLD`; otherwise `ALLOW`.

| Rule | Action |
|---|---|
| `DIGEST_MISMATCH`, `REQUEST_EXPIRED`, `EXPIRES_BEFORE_CREATED`, `NON_POSITIVE_AMOUNT`, `MISSING_RECIPIENT` | DENY |
| `CEILING_ON_UNTRUSTED_DEVICE`: above the ceiling, from a device with no approved payment | DENY |
| `INR_CEILING` (above INR 5,000), `BTC_CEILING` (above 0.01 BTC) | HOLD |
| `MODEL_HIGH_RISK` (score 50 or more), `MODEL_UNAVAILABLE`, `AMBIGUOUS_AMOUNT` | HOLD |

## API

| Call | Body | Returns |
|---|---|---|
| `POST /evaluate` | a transaction, as in `demo_fixtures.json` | `decision`, `risk_score`, `triggered_rules`, `reasons`, `token`, `case_id` |
| `GET /case/{tx_id}` | none | the case pack |
| `POST /case/{tx_id}/ask` | `{"question": "why was it blocked?"}` | an answer citing `[evidence_id]`, or `INSUFFICIENT_EVIDENCE` |
| `POST /case/{tx_id}/verify` | the exported pack, or just its `manifest` and `manifest_hmac`; empty checks the stored copy | `VALID` or `TAMPERED`, with the problems found |
| `GET /health` | none | whether the model is loaded |

Status codes: `409` the `tx_id` was already used for a different request, `422` unreadable request, `404` no such case. Sending the same request again returns the first decision.

**Amounts** are whole minor units: paise for INR, satoshis for BTC. **`request_digest`** is the SHA-256 of the ten other fields as strings (null becomes an empty string), as JSON with sorted keys and no spaces; see `request_digest()` in `features.py`.

**Checking the token in VAJRA Pay (Python):**

```python
from features import request_digest
from forensics import token_allows_debit
ok = token_allows_debit(TOKEN_KEY, reply["token"], tx["tx_id"], request_digest(tx), time.time())
```

`TOKEN_KEY` is `VAJRA_TOKEN_KEY` as bytes. In another language: HMAC-SHA-256 over `token.payload` as JSON with sorted keys and no spaces, then check the decision, `tx_id`, digest and expiry.

**Settings** (environment variables, all optional): `VAJRA_TOKEN_KEY` (shared with Pay) and `VAJRA_CASE_KEY` (never share it), 32 or more characters each, otherwise generated in the state folder; `VAJRA_STATE_DIR` (default `state/`); `VAJRA_SEED_CSV`; `VAJRA_MODEL`. Delete the state folder to start over.

## The case pack

`case`, `timeline`, `graph` (sender → devices and recipients → other senders sharing them), `summary` and `evidence` (`EV-<tx_id>-01` to `-08`). The manifest holds a SHA-256 for each part and is signed with HMAC-SHA-256. Changing the file, or the case in the database, is detected. Someone holding the case key could re-sign a change.

The assistant uses no language model. It picks a topic with TF-IDF and returns sentences filled in from the evidence, so it cannot invent facts; it can misread a question. On 104 phrasings it was not trained on, 81 were handled correctly, 15 got an unnecessary `INSUFFICIENT_EVIDENCE`, and 8 got real evidence on the wrong topic. To improve it, add phrasings to `question_bank.json`.

## Model results

Senders in train, val and test never overlap. All choices were made on val. PR-AUC for random guessing would be 0.004.

| | val | test |
|---|---|---|
| PR-AUC, reported labels | 0.668 | 0.599 |
| PR-AUC, true labels (evaluation only) | 0.748 | 0.752 |

Test confusion matrix at the HOLD line, reported labels: 217 frauds held, 87 missed, 342 legitimate payments held, 74,594 passed. Many of the 342 are frauds that nobody reported: against the true labels it is 200.

What the numbers mean, against the true labels on test:

| | Fraud stopped | Legitimate payments stopped |
|---|---|---|
| Model alone | 359 of 488 (74%) | 0.27% |
| Ceilings alone | 340 of 488 (70%) | 10.9% |
| Everything together | 396 of 488 (81%) | 11.2% |

- **The ceilings cause almost all false alarms.** About one legitimate payment in nine is above INR 5,000 or 0.01 BTC. Change them in `POLICY` in `vajra_ai_app.py`.
- **The model is good at mule fan-out (280 of 334) and weak at scams where the victim pays willingly:** investment 10 of 50, lottery fee 0 of 15.
- **The anomaly score adds little.** On val, the best LightGBM without it scored 0.673 against 0.668 for the hybrid. The hybrid is used because the specification asks for it.
- The results come from synthetic data and say nothing certain about real payments.

## Retrain

```
python train_model.py --data path/to/dataset
```

The folder needs `accounts.csv`, `requests.csv`, `receipts.csv` and `labels.csv`. It takes about 10 minutes on two cores and writes `model_bundle.joblib` and `training_report.json`. `model_bundle.joblib` is a pickle: load only files you trust.

## Limits

- There is no login on the API. Keep it on `127.0.0.1` or behind VAJRA Pay's backend.
- Run one server process; the history and graph live in its memory and are rebuilt from SQLite at start.
- A live server knows only `demo_history.csv` and what it has seen since, so the graph starts nearly empty.
- `/docs` loads its page assets from the internet. The API itself does not use the network.

## Files

`features.py` cleaning, features, graph (shared by training and the API) · `train_model.py` training · `scoring.py` the saved model · `vajra_ai_app.py` API, rules, storage · `forensics.py` case packs, signatures, verification · `assistant.py` questions · `test_fixtures.py` tests · `demo.py` live demo
