"""VeriSettle end-to-end demo.

Runs the full A2A settlement flow offline against the local HSP mock:
  terms -> on-chain binding (calldata) -> Cart Mandate -> ES256K JWT + HMAC
  -> POST /merchant/orders -> wallet signature (mock advance) -> finality
  watch -> on-chain settlement attestation (calldata).

Nothing here needs real merchant credentials; pass --rpc/--private-key to
broadcast the registration + attestation transactions to HSK Chain.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import requests
from eth_abi import encode
from eth_utils import keccak

import mandate as M
from finality import wait_finalized
from hsp import HspClient, generate_merchant_keypair, make_merchant_jwt
from mock_hsp import MockHsp, serve

KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "merchant.key")


def selector(sig: str) -> bytes:
    return keccak(text=sig)[:4]


def calldata(sig: str, types: list, args: list) -> str:
    return "0x" + (selector(sig) + encode(types, args)).hex()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18901)
    ap.add_argument("--rpc", default=os.environ.get("HSK_RPC", ""))
    ap.add_argument("--private-key", default=os.environ.get("HSK_PRIVATE_KEY", ""))
    ap.add_argument("--receiver", default="0x99c12865b7e4e0cb8a708b448909b76aa1729afd")
    ap.add_argument("--amount", default="10.00")
    ap.add_argument("--service", default="Oracle attestation service")
    args = ap.parse_args()

    # 1. merchant key pair (ES256K) ----------------------------------------
    if os.path.exists(KEY_FILE):
        priv = bytes.fromhex(open(KEY_FILE).read().strip())
        print(f"[key] loaded {KEY_FILE}")
    else:
        priv = generate_merchant_keypair()
        open(KEY_FILE, "w").write(priv.hex())
        os.chmod(KEY_FILE, 0o600)
        print(f"[key] generated -> {KEY_FILE} (keep secret)")
    client = HspClient(
        app_key="ak_demo",
        app_secret="sk_demo_secret",
        merchant_private_key=priv,
        merchant_name="VeriSettle Demo",
        env="qa",
    )
    print(client.public_key_pem())

    # 2. terms -------------------------------------------------------------
    terms = M.PaymentTerms(
        terms_id=f"TERMS-{int(time.time())}",
        receiver=args.receiver,
        token=M.HSK_USDC,
        amount=args.amount,
        expiry=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400)),
        agent_id="receiver-agent-01",
        service=args.service,
        conditions={"oracle": "chainlink-ccip", "min_confirmations": 12},
    )
    th = terms.terms_hash()
    print(f"\n[terms] id={terms.terms_id} hash=0x{th.hex()}")
    print("  on-chain registerTerms calldata:")
    print("  " + calldata(
        "registerTerms(bytes32,address,address,uint256,uint256)",
        ["bytes32", "address", "address", "uint256", "uint256"],
        [th, terms.receiver, terms.token, int(float(terms.amount) * 10**6), terms.expiry_unix()],
    ))

    # 3. start mock HSP ----------------------------------------------------
    mock = MockHsp("ak_demo", "sk_demo_secret", client.public_key)
    httpd = serve(mock, args.port)
    client.base = f"http://127.0.0.1:{args.port}"
    print(f"\n[mock] HSP listening on 127.0.0.1:{args.port}")

    # 4. build + sign mandate ---------------------------------------------
    prid = M.new_payment_request_id()
    contents_for_hash = None
    # cart_hash is over `contents`, so build contents first via a helper:
    from hsp import canonical_json
    import hashlib
    tmp = M.build_cart_mandate(
        terms, prid, client.merchant_name, "placeholder", cart_expiry=terms.expiry
    )
    ch = M.cart_hash(tmp["contents"])
    jwt = make_merchant_jwt(ch, client.merchant_name, priv)
    cart_mandate = M.build_cart_mandate(
        terms, prid, client.merchant_name, jwt, cart_expiry=terms.expiry
    )

    # 5. pre-flight verification (the guard) ------------------------------
    problems = M.verify_mandate_against_terms(cart_mandate, terms)
    print(f"\n[verify] mandate vs terms: {'OK' if not problems else problems}")
    if problems:
        return 2

    # 6. create order ------------------------------------------------------
    res = client.create_order(cart_mandate)
    print(f"\n[order] HTTP {res['status']}: {json.dumps(res['json'])[:200]}")
    if res["json"].get("code") != 0:
        return 3
    payment_url = res["json"]["data"]["payment_url"]
    print(f"  payment_url: {payment_url}")

    # 7. wallet signature + settlement (mock advances the state machine) ---
    print("\n[wallet] payer signs x402 transferWithAuthorization ...")
    for _ in range(6):
        requests.post(
            f"http://127.0.0.1:{args.port}/_test/advance",
            params={"payment_request_id": prid},
            timeout=5,
        )
        time.sleep(0.2)

    print("[finality] watching payment state ...")
    record = wait_finalized(client, prid, timeout=30, poll=1.0, on_state=lambda s, r: print(f"  -> {s}"))
    print(f"[finality] FINALIZED tx={record.get('tx_signature')}")

    # 8. on-chain attestation ---------------------------------------------
    tx = record.get("tx_signature") or "0x" + "0" * 64
    txh = bytes.fromhex(tx[2:]) if tx.startswith("0x") else bytes(32)
    print("\n[attest] on-chain attest calldata:")
    print("  " + calldata(
        "attest(bytes32,bytes32,uint8)",
        ["bytes32", "bytes32", "uint8"],
        [th, txh, 6],  # 6 = payment-finalized rank
    ))

    httpd.shutdown()
    print("\n[demo] done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
