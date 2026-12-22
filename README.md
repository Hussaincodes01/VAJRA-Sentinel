# VAJRA Sentinel

A security layer that sits between a payment app and its money. It scores each payment with AI, signs a decision with hybrid post-quantum cryptography, lets only a separate ledger move funds, isolates a compromised server at the firewall, and keeps evidence that can be verified by someone else.

It comes with a lab that attacks it: 80 attack cases, 5 payment baselines and 6 incident rehearsals, all run live.

Everything is synthetic. No real money, bank, blockchain or customer is involved.

## Start

**Linux or WSL 2**, with Python 3.12. The lab needs root because it builds a real firewall, inside its own network namespaces; your machine's own network is not changed.

```
sudo apt install iproute2 nftables python3.12-venv
sudo git clone https://github.com/Hussaincodes01/VAJRA-Sentinel /opt/vajra-sentinel && cd /opt/vajra-sentinel
sudo python3.12 -m venv .venv && sudo .venv/bin/pip install -r requirements.txt
sudo ./vajra up
sudo ./vajra attack run REH-A
```

Use `/opt`, not your home folder: each service runs as its own user and must be able to read the code.

**macOS, Windows or no sudo:**

```
docker build -t vajra-sentinel .
docker run --rm -it --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined vajra-sentinel
```

## Show it to someone

```
vajra attack run REH-A        a stolen server identity tries to drain a wallet (Binance-inspired)
vajra attack run REH-B        a strange process appears on one server (Kotak-inspired)
vajra attack run REH-C        a debit without matching approvals (BCCI-inspired)
vajra status                  services, firewall, policy, incidents
vajra case list               then: vajra case show ID, vajra case ask ID "why was it stopped?"
vajra trace TX-ID             every handoff between services, with its evidence
vajra handoff CASE-ID         a sealed case file another investigator can check offline
vajra verify FILE --keys K    VALID or TAMPERED; add --flip 900 to change one bit first
vajra attack run all --brief  everything, about 5 minutes
```

Keep `vajra watch` open in a second terminal to see the evidence arrive. `vajra --help` lists the rest.

## Run it as a service

```
sudo ./vajra serve --ui http://localhost:3000
```

This starts the lab if needed and an HTTP API on `http://127.0.0.1:8700`, and prints a token. List your UI's address after `--ui`.

- `docs/ui/vajra-ui.schema.json`: one file with data types, endpoints, real example replies, suggested screens and display rules.
- `docs/ui/openapi.json`: the same API as OpenAPI 3.1, for code generators and API tools.

Both are generated from the running code (`vajra schema`), and CI fails if they drift.

**Put another payment app behind the layer:** `vajra tenant NAME --inr 5000 --btc 0.01` signs a new policy for it, with its own limits, users and cases.

## How a payment travels

```
customer → Pay node → AI risk → Pay node → ledger
              │          │                    │
              └──────────┴── evidence vault ──┘      controller: identity, policy, quarantine      monitor: watches all
```

1. The Pay node creates a request that can never change afterwards.
2. The risk service scores it with the [AI Core](vajra_core/README.md) (IsolationForest + LightGBM), applies the signed policy, and signs ALLOW, HOLD or DENY.
3. The ledger trusts nobody. It checks both signatures, the expiry, that amount and recipient match, the approvals, the user and the balance, then debits and credits in one transaction.
4. Every service sends signed records to the vault as they happen.

If anything needed is missing, the payment waits and expires. It is never waved through.

| | |
|---|---|
| Signatures | Ed25519 **and** ML-DSA-65 (FIPS 204); both must verify |
| Key exchange | X25519 **and** ML-KEM-768 (FIPS 203), new keys for every session |
| Stored evidence | AES-256-GCM, each record's key wrapped with X25519 + ML-KEM-768 |
| Custody | SHA-256 of the exact bytes, signed append-only chain, Merkle checkpoints |
| Isolation | One network namespace and one system user per service, default-deny nftables, 3 GB memory cap |
| Assistant | TF-IDF retrieval over one case's verified records; cites them or answers `INSUFFICIENT_EVIDENCE` |

`vajra controls` lists all 50 planned controls, where each is enforced and which attack proves it: 48 are implemented and 2 are partial.

## Why the results can be believed

- A case never asks the service under attack whether it was safe. It reads the ledger file directly, opens real connections from real network zones, and reads the kernel's packet counters.
- After every case the whole ledger is reconciled and the case's evidence is re-verified.
- **`tools/prove_tests.py` removes 23 defences, one at a time, and checks that the attack then gets through.** All 23 removals are caught.
- Cases that cannot run are reported as BLOCKED or NOT RUN, never as passes.

## Limits

- This is a lab, not a certified product, and it cannot show what would have happened at a real institution.
- All services share one machine and one kernel. Whoever controls that machine controls everything. Real use needs separate hosts and keys in an HSM or KMS.
- The channel between services is our own protocol and has had no outside review. At a public edge use TLS 1.3 with X25519MLKEM768 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024)).
- A hijacked Pay node could still misuse sessions of customers who are signed in to it, within the policy limits, until it is isolated.
- The ceilings stop about 11% of legitimate payments in the synthetic data, and the model misses most scams in which the victim pays willingly. See the AI Core's README.
- Administrators sign in with a password only; there is no second factor. Live model drift is not monitored, and the vulnerability report in SC-02 is a fixture.

## The incidents behind the rehearsals

They reproduce a class of failure, not the real events.

- **Binance, 29 Oct 2026:** [unauthorised access to an internal wallet-signing service](https://www.binance.com/square/post/384314395829022).
- **Kotak Mahindra Bank, 14 Dec 2026:** [suspicious activity in parts of its cloud; services suspended and restored](https://www.businesstoday.in/industry/banks/story/hours-of-disruption-failed-upi-payments-what-went-wrong-at-kotak-bank-573241-2026-12-14).
- **Bank of Maharashtra and BCCI, 14–17 Dec 2026:** [unauthorised debits; the bank reversed BCCI's INR 3.92 crore](https://www.moneylife.in/article/bank-of-maharashtra-otp-system-breached-925-crore-siphoned-from-accounts-including-bcci-and-state-road-scheme/82514.html).

## Work on it

```
.venv/bin/python -m pytest -q                                              unit tests, no root needed
sudo VAJRA_LIVE=1 .venv/bin/python -m pytest -q tests/test_console_live.py  API contract
sudo .venv/bin/python tools/prove_tests.py                                 negative controls, about 12 minutes
vajra train                                                                regenerate the data, retrain, promote only if it passes
```

CI runs the unit tests, all attacks, the API contract and the Docker image on every push to `main`.

`sentinel/`: `controller` `pay` `risk` `ledger` `vault` `monitor` are the services; `pqc` and `channel` the cryptography; `lab` the network, processes and faults; `cases/` the attacks; `console` the API. `vajra_core/` is the AI Core.
