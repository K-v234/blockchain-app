import hashlib
import os
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

import app


class LedgerSecurityTests(unittest.TestCase):
    def setUp(self):
        self.old = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        app.blockchain = self.chain = app.Blockchain.__new__(app.Blockchain)
        self.chain.chain, self.chain.utxos, self.chain.mempool = [], {}, []
        self.chain.difficulty = 1
        self.chain.create_genesis()
        self.client = app.app.test_client()
        self.a, self.b = app.Wallet(), app.Wallet()
        self.a_coin = self.mine(self.a)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def mine(self, wallet):
        return self.chain.mine_block(wallet.get_address()).transactions[0].txid

    def balance(self, wallet):
        return self.client.get(f"/balance/{wallet.get_address()}").json["balance"]

    def tx(self, wallet, coin, *amounts, to=None):
        vin = [{"txid": coin, "vout": 0, "signature": "", "pubkey": wallet.serialize_public_key().hex()}]
        vout = [{"amount": n, "address": (to or self.b).get_address()} for n in amounts]
        tx = app.Transaction(vin, vout)
        digest = hashlib.sha256(app.signature_message(tx)).digest()
        vin[0]["signature"] = wallet.private_key.sign(
            digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))).hex()
        tx.txid = tx.calculate_txid()
        return tx.to_dict()

    def send(self, data):
        return self.client.post("/transaction/send", json=data)

    def test_valid_spend(self):
        self.assertEqual(self.send(self.tx(self.a, self.a_coin, 20)).status_code, 200)
        self.mine(app.Wallet())
        self.assertEqual(self.balance(self.b), 20)

    def test_bad_amounts_rejected(self):
        for amounts in [(1000000,), (1000, -950), (0,), (0.00001,), ("5",), (float("nan"),)]:
            with self.subTest(amounts=amounts):
                self.assertEqual(self.send(self.tx(self.a, self.a_coin, *amounts)).status_code, 400)

    def test_mempool_double_spend_rejected(self):
        self.assertEqual(self.send(self.tx(self.a, self.a_coin, 50)).status_code, 200)
        self.assertEqual(self.send(self.tx(self.a, self.a_coin, 50, to=self.a)).status_code, 400)

    def test_client_txid_cannot_overwrite_coins(self):
        b_coin = self.mine(self.b)
        forged = self.tx(self.a, self.a_coin, 50, to=self.a)
        forged["txid"] = b_coin
        self.send(forged)
        self.mine(app.Wallet())
        self.assertEqual(self.balance(self.b), 50)

    def test_coinbases_in_same_second_are_distinct(self):
        w = app.Wallet()
        self.mine(w)
        self.mine(w)
        self.assertEqual(self.balance(w), 100)

    def test_server_keeps_no_keys(self):
        address = self.client.get("/wallet/new").json["address"]
        self.assertEqual(self.client.get(f"/wallet/key/{address}").status_code, 404)

    def test_script_as_miner_address_rejected(self):
        response = self.client.post("/mine", json={"miner_address": "<img src=x onerror=alert(1)>"})
        self.assertEqual(response.status_code, 400)

    def test_supply_cap(self):
        app.MAX_SUPPLY, old = 120, app.MAX_SUPPLY
        try:
            for _ in range(3):
                self.mine(self.a)
            self.assertEqual(self.chain.total_issued(), 120)
        finally:
            app.MAX_SUPPLY = old


if __name__ == "__main__":
    unittest.main()
