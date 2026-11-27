# DoraHacks BUIDL submission — VeriSettle (ready to paste)

Hackathon: HSK Chain Horizon Hackathon · Seoul — https://dorahacks.io/hackathon/hskchainseoul/build
Account: testnetfdn (u_78c92f626b9589)
Track: **Agent Payments & A2A Settlement (HSP: HashKey Settlement Platform)**
Looking for teammates: **No**

## Build name
VeriSettle — Verifiable A2A Settlement Agent

## Brief description (≤256 chars)
Verifiable agent-to-agent settlement on HSP / HSK Chain: on-chain terms binding, ES256K-signed HSP Cart Mandate, and on-chain attestation only after payment-finalized.

## Long description (Markdown)
```markdown
## Problem
Agents trade services with each other, but agent-to-agent (A2A) payments lack verifiable terms and guaranteed settlement: a payer can dispute what was agreed, a mandate can be altered after signing, and settlement can be attested before it is irreversible.

## How it works
1. The receiving agent publishes its payment terms (payee, token, amount, expiry, conditions).
2. VeriSettle binds them on HSK Chain mainnet via `MandateRegistry.registerTerms` — `termsHash = keccak256(canonical terms)`.
3. The payment agent builds the HSP Cart Mandate from the bound terms; a pre-sign drift check (payee / token / amount / expiry) must pass.
4. It signs the ES256K `merchant_authorization` JWT (`cart_hash = SHA256(canonical contents)`) and the HMAC-SHA256 request, then POSTs `/api/v1/merchant/orders`.
5. The payer wallet signs the x402 (EIP-3009) `transferWithAuthorization`; the HSP gateway executes it on-chain.
6. A finality watcher tracks the HSP state machine (`included → safe → finalized`) and attests the settlement tx on-chain only at `payment-finalized`.

## Key features
- Two-hash binding: on-chain `termsHash` + ES256K-signed `cart_hash`
- Pre-sign drift verification; replay resistance (single-use HMAC nonce)
- One-time mandate (`cart_mandate_id`) and `payment_request_id` dedup
- Finality-gated on-chain attestation with reorg signalling
- Offline HSP gateway mock + 9/9 negative-test suite (drift, cart_hash, nonce replay, duplicate, expired JWT)

## Tech stack
Solidity 0.8.24 (`MandateRegistry`, HSK Chain mainnet) · Python agent (HMAC-SHA256, ES256K/secp256k1 JWT, RFC-8785 canonical JSON) · HSP x402 v2 (EIP-3009) · HSK Chain RPC (chainId 177).

## Hackathon requirements
Built on HSK Chain · uses the HSP API for A2A payments (Payment Mandate → wallet signature → gateway execution) · `MandateRegistry` contract is immutable with no admin keys.
```

## Links (fill when available)
- GitHub Repo: _pending (publish repo)_
- Demo: _pending public URL (demo page: `web/index.html`, serves locally)_
- Contract: _pending mainnet address (deploy via `agent/deploy.py deploy`)_

## Notes
- The DoraHacks submission modal got stuck in a "Creating…" loading state during automation (2026-11-21); the Build appears to exist. Complete manually: Submit Build → select "VeriSettle — Verifiable A2A Settlement Agent" → track "Agent Payments & A2A Settlement (HSP: HashKey Settlement Platform)" → teammates No → agree → Submit for Review.
- Mandatory for prizes: deploy `MandateRegistry` on HSK Chain mainnet (needs a funded wallet).
