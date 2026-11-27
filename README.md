# VeriSettle — Verifiable A2A Settlement Agent

**HSK Chain Horizon Hackathon · Seoul — Track 2: Agent Payments & A2A Settlement (HSP)**

VeriSettle is a payment agent that treats an HSP Cart Mandate as a *verifiable
settlement instrument*. A receiving agent publishes its payment terms; the
payer-side agent binds those terms on-chain (HSK Chain mainnet), builds the HSP
mandate from the bound terms, and — only after HSP reports the payment
`payment-finalized` — attests the settlement transaction on-chain. Every step
is cryptographically checked, so a mandate cannot be issued, signed, or
attested against terms that differ from what the receiver asked for.

```
receiver agent                VeriSettle payment agent             HSP gateway
     |  terms (amount/payee/expiry)   |                                  |
     |------------------------------->|  registerTerms(termsHash,...)    |
     |                                |  -- HSK Chain mainnet ---------> |
     |                                |  build Cart Mandate from terms   |
     |                                |  ES256K JWT (cart_hash) + HMAC    |
     |                                |  POST /merchant/orders --------> |
     |                                |  payment_url (wallet signature)  |
     |                                |  watch payment state machine     |
     |                                |  attest(termsHash, txHash)       |
     |                                |  -- HSK Chain mainnet ---------> |
```

## Why this is not "just another payment bot"

* **Terms binding** — the receiver's terms are hashed on-chain first
  (`termsHash = keccak256(canonical terms)`). Before signing, the agent calls
  `MandateRegistry.verifyTerms(...)`; the HSP mandate's `pay_to`, token,
  amount and expiry must equal the registered terms.
* **Mandate integrity** — the ES256K `merchant_authorization` JWT pins
  `cart_hash = SHA256(canonical contents)`. The gateway recomputes it; a
  mismatched mandate is rejected.
* **Replay resistance** — one-time mandates consume their `cart_mandate_id`
  (HSP `40001`), `payment_request_id` dedup (`10004`), and HMAC nonces are
  single-use per 5-minute window.
* **Finality, not optimism** — the agent watches the HSP state machine
  (`included → safe → finalized`) and attests only on `payment-finalized`,
  surfacing reorg regressions instead of ignoring them.

## Layout

```
contracts/MandateRegistry.sol   terms registry + settlement attestation (HSK mainnet)
agent/hsp.py                    canonical JSON, HMAC-SHA256, ES256K JWT, HSP client
agent/mandate.py                PaymentTerms, Cart Mandate builder, drift verifier
agent/finality.py               payment state-machine watcher
agent/mock_hsp.py               offline HSP gateway mock (verifies HMAC/JWT/hash)
agent/demo.py                   end-to-end demo (offline)
agent/selftest.py               negative tests (tamper/replay/dup/expiry)
agent/deploy.py                 deploy + registerTerms + attest (HSK Chain RPC)
build/MandateRegistry.{abi,bin} compiled artifact
docs/DESIGN.md                  security model & threat analysis
```

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r agent/requirements.txt
.venv/bin/python agent/compile.py          # -> build/MandateRegistry.{abi,bin}
.venv/bin/python agent/demo.py             # full flow against the mock gateway
.venv/bin/python agent/selftest.py         # 9 guard checks (all PASS)
```

## Go live (mainnet)

```bash
export HSK_RPC=https://mainnet.hsk.xyz
export HSK_PRIVATE_KEY=0x...        # funded HSK Chain wallet (gas = HSK)
.venv/bin/python agent/deploy.py deploy
.venv/bin/python agent/deploy.py register --contract 0x.. \
    --terms-hash 0x.. --receiver 0x.. --token 0x054ed45810DbBAb8B27668922D110669c9D88D0a \
    --amount 1000000 --expiry 1795000000
# after the payer settles and the agent observes payment-finalized:
.venv/bin/python agent/deploy.py attest --contract 0x.. \
    --terms-hash 0x.. --tx-hash 0x.. --status 6
```

HSK Chain mainnet: RPC `https://mainnet.hsk.xyz`, chainId `177`, explorer
`https://hsk.blockscout.com`, USDC `0x054ed45810DbBAb8B27668922D110669c9D88D0a`
(EIP-3009, 6 decimals). HSP production: `https://hsp.hashkey.com`.

## HSP credentials

The HSP Merchant API needs an organisation + application (`app_key` /
`app_secret`) and a registered secp256k1 public key — see
`https://hashkey-merchant.github.io/docs/en/onboarding.md`. The agent ships a
mock gateway so the entire flow is runnable and testable without credentials;
point `HspClient(env="qa"|"prod")` at the real endpoints when credentials are
issued.

## Status

- [x] Mandate builder + terms binding + drift verification
- [x] HMAC-SHA256 + ES256K JWT + canonical JSON
- [x] Finality watcher with reorg signalling
- [x] Negative test suite (9/9 PASS)
- [ ] HSP merchant onboarding (org + app credentials) — pending
- [ ] HSK Chain mainnet deployment — pending funded wallet
- [ ] Demo UI
