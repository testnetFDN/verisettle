# VeriSettle — security model

## Actors

* **Receiver agent** — publishes payment terms for a service it will render.
* **Payment agent (VeriSettle)** — the payer-side agent. Builds and signs the
  HSP mandate, drives the wallet signature, watches settlement, attests.
* **HSP gateway** — HashKey Merchant: verifies HMAC + ES256K JWT, executes the
  x402 (EIP-3009 / Permit2) transfer on-chain, reports the payment state.
* **MandateRegistry** — immutable HSK Chain mainnet contract. Stores the terms
  binding and the settlement attestation.

## Two hashes, two trust anchors

| Hash | Over | Anchor | Protects |
|------|------|--------|----------|
| `termsHash = keccak256(canonical(terms))` | off-chain terms (receiver, token, amount, expiry, conditions) | MandateRegistry (`registerTerms`, `verifyTerms`) | the mandate can only be issued against terms the receiver actually registered |
| `cart_hash = SHA256(canonical(contents))` | HSP `cart_mandate.contents` | ES256K JWT `merchant_authorization` | the gateway settles exactly the contents that were signed |

`verify_mandate_against_terms()` additionally checks `pay_to`, token contract,
amount, chain and expiry field-by-field, so a mandate cannot drift from the
registered terms even if both hashes were somehow produced from a bad input.

## Threats and countermeasures

| Threat | Countermeasure | Tested |
|---|---|---|
| Mandate issued for a different payee/amount than the receiver asked | on-chain `verifyTerms` + off-chain field-by-field drift check before signing | `selftest.py [1]` |
| Mandate contents altered after signing | gateway recomputes `cart_hash` over canonical contents; JWT covers it | `[2]` |
| Request replay / forged request | HMAC-SHA256 (per-request) + single-use nonce (±300 s) | `[3]` |
| Same mandate paid twice | one-time mandate consumes `cart_mandate_id` (`40001`) | `[4]` |
| Same payment request resubmitted | `payment_request_id` dedup (`10004`) | mock |
| Stale/expired mandate | `cart_expiry` + JWT `exp` checked | `[5]` |
| Attesting before settlement is irreversible | finality watcher requires `payment-finalized`; reorg regression surfaced | `finality.py` |
| Terms revoked after mandate issued | `revokeTerms` blocked once attested; registrar-only | contract |
| Settlement record tampering | one attestation per `termsHash`; tx hash + status + attester emitted on-chain | contract |

## Settlement finality

HSP states: `payment-required → submitted → verified → processing → included →
safe → finalized` (or `failed`). `payment-included` means the tx is in a block;
`payment-safe` means reorg risk is negligible; `payment-finalized` means
irreversible. VeriSettle attests **only** on `payment-finalized`. A state
regression (e.g. `safe → processing`) is logged as a reorg signal rather than
silently accepted.

## Trust assumptions

* The receiver's terms are authentic (out of scope: agent identity layer).
* HSP is honest about the state machine (we read it, we don't trust a local
  flag). The on-chain attestation records the *observed* status, so a false
  attestation is detectable by comparing with HSP's own records.
* The merchant private key (ES256K) and `app_secret` (HMAC) stay server-side.

## Deployment

* Contract: HSK Chain mainnet (chainId 177), immutable, no admin keys.
* Payment: HSP production `https://hsp.hashkey.com`, USDC on HSK Chain
  (`0x054ed45810DbBAb8B27668922D110669c9D88D0a`, EIP-3009).
