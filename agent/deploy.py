"""Deploy MandateRegistry and broadcast registerTerms/attest to HSK Chain.

Self-contained JSON-RPC + eth-account signer (no external node needed).

  python deploy.py deploy   --rpc https://mainnet.hsk.xyz --private-key 0x..
  python deploy.py register --rpc ... --private-key ... --contract 0x.. \
      --terms-hash 0x.. --receiver 0x.. --token 0x.. --amount 1000000 --expiry 1795000000
  python deploy.py attest   --rpc ... --private-key ... --contract 0x.. \
      --terms-hash 0x.. --tx-hash 0x.. --status 6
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
from eth_utils import keccak, to_checksum_address
from eth_account import Account

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BUILD = os.path.join(ROOT, "build")
ABI = json.load(open(os.path.join(BUILD, "MandateRegistry.abi")))
BIN = open(os.path.join(BUILD, "MandateRegistry.bin")).read().strip()


def selector(sig: str) -> bytes:
    return keccak(text=sig)[:4]


def calldata(sig: str, types: list, args: list) -> str:
    return "0x" + (selector(sig) + encode(types, args)).hex()


class Rpc:
    def __init__(self, url: str):
        self.url = url
        self.n = 0

    def call(self, method: str, params: list):
        self.n += 1
        r = requests.post(
            self.url,
            json={"jsonrpc": "2.0", "id": self.n, "method": method, "params": params},
            timeout=30,
        )
        j = r.json()
        if "error" in j:
            raise RuntimeError(f"{method}: {j['error']}")
        return j["result"]


def send(rpc: Rpc, acct: Account, to: str | None, data: str, value: int = 0) -> str:
    if to:
        to = to_checksum_address(to)
    chain_id = int(rpc.call("eth_chainId", []), 16)
    nonce = int(rpc.call("eth_getTransactionCount", [acct.address, "latest"]), 16)
    gas = int(
        rpc.call("eth_estimateGas", [{"from": acct.address, "to": to, "data": data, "value": hex(value)}]),
        16,
    )
    try:
        tip = int(rpc.call("eth_maxPriorityFeePerGas", []), 16)
        base = int(rpc.call("eth_gasPrice", []), 16)
        tx = {
            "nonce": nonce,
            "to": to,
            "value": value,
            "gas": gas,
            "data": data,
            "chainId": chain_id,
            "type": 2,
            "maxPriorityFeePerGas": tip,
            "maxFeePerGas": base * 2 + tip,
        }
    except Exception:
        gas_price = int(rpc.call("eth_gasPrice", []), 16)
        tx = {
            "nonce": nonce,
            "to": to,
            "value": value,
            "gas": gas,
            "data": data,
            "chainId": chain_id,
            "gasPrice": gas_price,
        }
    signed = acct.sign_transaction(tx)
    raw = signed.raw_transaction.hex()
    if not raw.startswith("0x"):
        raw = "0x" + raw
    txh = rpc.call("eth_sendRawTransaction", [raw])
    return txh


def wait_receipt(rpc: Rpc, txh: str, timeout: int = 120) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = rpc.call("eth_getTransactionReceipt", [txh])
        if r:
            return r
        time.sleep(3)
    raise RuntimeError("no receipt")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["deploy", "register", "attest", "call"])
    ap.add_argument("--rpc", default=os.environ.get("HSK_RPC", ""))
    ap.add_argument("--private-key", default=os.environ.get("HSK_PRIVATE_KEY", ""))
    ap.add_argument("--contract", default="")
    ap.add_argument("--terms-hash", default="")
    ap.add_argument("--receiver", default="")
    ap.add_argument("--token", default="")
    ap.add_argument("--amount", default="0")
    ap.add_argument("--expiry", default="0")
    ap.add_argument("--tx-hash", default="")
    ap.add_argument("--status", type=int, default=6)
    ap.add_argument("--data", default="")
    args = ap.parse_args()

    if not args.rpc or not args.private_key:
        print("need --rpc and --private-key (or HSK_RPC / HSK_PRIVATE_KEY)")
        return 2
    rpc = Rpc(args.rpc)
    acct = Account.from_key(args.private_key)
    print(f"[deploy] chainId={int(rpc.call('eth_chainId', []),16)} from={acct.address}")

    if args.cmd == "deploy":
        txh = send(rpc, acct, None, "0x" + BIN)
        print(f"[deploy] tx={txh}")
        rc = wait_receipt(rpc, txh)
        addr = rc.get("contractAddress")
        print(f"[deploy] contract={addr} status={rc.get('status')} gasUsed={int(rc.get('gasUsed','0x0'),16)}")
        print(f"[deploy] verify at {os.environ.get('HSK_EXPLORER','https://hsk.blockscout.com')}/address/{addr}")
        return 0

    if not args.contract:
        print("need --contract")
        return 2

    if args.cmd == "register":
        data = calldata(
            "registerTerms(bytes32,address,address,uint256,uint256)",
            ["bytes32", "address", "address", "uint256", "uint256"],
            [
                bytes.fromhex(args.terms_hash[2:]),
                args.receiver,
                args.token,
                int(args.amount),
                int(args.expiry),
            ],
        )
    elif args.cmd == "attest":
        data = calldata(
            "attest(bytes32,bytes32,uint8)",
            ["bytes32", "bytes32", "uint8"],
            [
                bytes.fromhex(args.terms_hash[2:]),
                bytes.fromhex(args.tx_hash[2:]),
                args.status,
            ],
        )
    else:
        data = args.data

    txh = send(rpc, acct, args.contract, data)
    print(f"[{args.cmd}] tx={txh}")
    rc = wait_receipt(rpc, txh)
    print(f"[{args.cmd}] status={rc.get('status')} gasUsed={int(rc.get('gasUsed','0x0'),16)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
