"""Secrets at rest: AES-256-GCM for AI keys, scrypt for passwords, SHA-256 for tokens."""

import base64
import hashlib
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import unittest
from unittest import mock

from modules import crypto

KEY_A = crypto.generate_secret_key()
KEY_B = crypto.generate_secret_key()
CONTEXT = "ai_api_key:glm"


def _with_key(key):
    return mock.patch.dict(os.environ, {crypto.SECRET_KEY_ENV: key})


class TestEncryption(unittest.TestCase):
    def setUp(self):
        patcher = _with_key(KEY_A)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_round_trip(self):
        blob = crypto.encrypt("sk-live-123", context=CONTEXT)
        self.assertEqual(crypto.decrypt(blob, context=CONTEXT), "sk-live-123")

    def test_the_plaintext_is_not_in_the_ciphertext(self):
        blob = crypto.encrypt("sk-live-123", context=CONTEXT)
        self.assertNotIn(b"sk-live-123", blob)

    def test_every_encryption_uses_a_fresh_nonce(self):
        """A repeated GCM nonce under one key leaks the XOR of the two
        plaintexts and lets an attacker forge tags. Same input, new blob."""
        first = crypto.encrypt("same", context=CONTEXT)
        second = crypto.encrypt("same", context=CONTEXT)
        self.assertNotEqual(first[1:13], second[1:13])

    def test_a_blob_moved_to_another_row_does_not_decrypt(self):
        """Without the context binding, copying glm's ciphertext into the
        openai row would quietly make it openai's key."""
        blob = crypto.encrypt("sk-live-123", context="ai_api_key:glm")
        with self.assertRaises(crypto.DecryptionError):
            crypto.decrypt(blob, context="ai_api_key:openai")

    def test_the_wrong_master_key_is_an_error_not_garbage(self):
        blob = crypto.encrypt("sk-live-123", context=CONTEXT)
        with _with_key(KEY_B), self.assertRaises(crypto.DecryptionError):
            crypto.decrypt(blob, context=CONTEXT)

    def test_any_altered_byte_is_detected(self):
        blob = crypto.encrypt("sk-live-123", context=CONTEXT)
        # The nonce, the sealed text, and the tag at the end.
        for index in (1, 13, len(blob) - 1):
            tampered = bytearray(blob)
            tampered[index] ^= 0x01
            with self.subTest(byte=index), self.assertRaises(crypto.DecryptionError):
                crypto.decrypt(bytes(tampered), context=CONTEXT)

    def test_blobs_that_are_not_ours_are_rejected_cleanly(self):
        blob = crypto.encrypt("sk-live-123", context=CONTEXT)
        for label, bad in (("empty", b""), ("truncated", blob[:20]),
                           ("unknown version", b"\x02" + blob[1:])):
            with self.subTest(blob=label), self.assertRaises(crypto.DecryptionError):
                crypto.decrypt(bad, context=CONTEXT)


class TestTheSecretKey(unittest.TestCase):
    def test_a_missing_key_is_a_configuration_error(self):
        with mock.patch.dict(os.environ, {crypto.SECRET_KEY_ENV: ""}):
            self.assertFalse(crypto.secret_key_configured())
            with self.assertRaises(crypto.SecretKeyError) as caught:
                crypto.encrypt("x", context=CONTEXT)
            # The message is what an operator acts on: say how to make one.
            self.assertIn("secret-key", str(caught.exception))
            with self.assertRaises(crypto.SecretKeyError):
                crypto.decrypt(b"\x01" + b"\x00" * 40, context=CONTEXT)

    def test_a_key_of_the_wrong_size_is_refused(self):
        """A 128-bit key would silently select AES-128; a typo'd one would
        encrypt everything under a key nobody can reproduce."""
        short = base64.urlsafe_b64encode(os.urandom(16)).decode()
        for label, value in (("16 bytes", short), ("not base64", "%%%%")):
            with self.subTest(key=label), _with_key(value):
                self.assertFalse(crypto.secret_key_configured())
                with self.assertRaises(crypto.SecretKeyError):
                    crypto.encrypt("x", context=CONTEXT)

    def test_a_generated_key_is_accepted_padded_or_not(self):
        """generate_secret_key strips the padding; an operator who pastes a
        padded key from another tool must reach the same key."""
        key = crypto.generate_secret_key()
        self.assertRegex(key, r"^[A-Za-z0-9_-]{43}$")
        self.assertNotEqual(key, crypto.generate_secret_key())
        with _with_key(key):
            self.assertTrue(crypto.secret_key_configured())
            blob = crypto.encrypt("x", context=CONTEXT)
        with _with_key(key + "="):
            self.assertEqual(crypto.decrypt(blob, context=CONTEXT), "x")


class TestTokens(unittest.TestCase):
    def test_key_fingerprint_is_stable_short_and_not_the_key(self):
        fp = crypto.key_fingerprint("sk-live-123")
        self.assertEqual(fp, crypto.key_fingerprint("sk-live-123"))
        self.assertRegex(fp, r"^[0-9a-f]{32}$")
        self.assertNotEqual(fp, crypto.key_fingerprint("sk-live-124"))

    def test_token_hash_is_a_sha256_digest(self):
        digest = crypto.token_hash("cookie-value")
        self.assertEqual(len(digest), 32)
        self.assertNotIn(b"cookie-value", digest)

    def test_new_tokens_carry_256_bits_and_never_repeat(self):
        tokens = {crypto.new_token() for _ in range(100)}
        self.assertEqual(len(tokens), 100)
        for token in tokens:
            self.assertRegex(token, r"^[A-Za-z0-9_-]{43,}$")


class TestPasswords(unittest.TestCase):
    def setUp(self):
        # 2^17 costs 128 MiB and ~0.3 s per call. The parameters travel in
        # the hash, so a cheaper N exercises exactly the same code.
        for name, value in (("SCRYPT_N", 2 ** 12), ("_dummy_hash", None)):
            patcher = mock.patch.object(crypto, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_hash_describes_its_own_parameters(self):
        encoded = crypto.hash_password("correct horse")
        self.assertRegex(encoded, r"^scrypt\$4096\$8\$1\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$")
        self.assertNotIn("correct horse", encoded)

    def test_verify_accepts_the_password_and_nothing_else(self):
        encoded = crypto.hash_password("correct horse")
        self.assertTrue(crypto.verify_password("correct horse", encoded))
        self.assertFalse(crypto.verify_password("correct horsE", encoded))
        self.assertFalse(crypto.verify_password("", encoded))

    def test_the_same_password_hashes_differently_each_time(self):
        """A per-hash salt, so two users with one password are not visible
        as two equal rows, and no precomputed table applies."""
        self.assertNotEqual(crypto.hash_password("same"), crypto.hash_password("same"))

    def test_raising_the_cost_does_not_lock_anyone_out(self):
        """verify reads N/r/p from the hash, so old hashes keep working after
        SCRYPT_N goes up -- and needs_rehash flags them for an upgrade."""
        encoded = crypto.hash_password("correct horse")
        self.assertFalse(crypto.needs_rehash(encoded))
        with mock.patch.object(crypto, "SCRYPT_N", 2 ** 13):
            self.assertTrue(crypto.verify_password("correct horse", encoded))
            self.assertTrue(crypto.needs_rehash(encoded))

    def test_one_password_typed_on_two_keyboards_is_one_password(self):
        """macOS input methods produce decomposed accents and IMEs produce
        full-width digits; NFKC makes both the password the user meant."""
        composed = crypto.hash_password("café-pass-12")
        self.assertTrue(crypto.verify_password("café-pass-12", composed))
        fullwidth = crypto.hash_password("pass１２３")
        self.assertTrue(crypto.verify_password("pass123", fullwidth))

    def test_a_stored_value_that_is_not_our_hash_never_verifies(self):
        for encoded in ("", "plaintext-password", "bcrypt$2b$12$abc",
                        "scrypt$x$8$1$c2FsdA$aGFzaA", "scrypt$4096$8$1$c2FsdA"):
            with self.subTest(encoded=encoded):
                self.assertFalse(crypto.verify_password("plaintext-password", encoded))
                self.assertTrue(crypto.needs_rehash(encoded))

    def test_burning_a_check_costs_a_real_scrypt_evaluation(self):
        """For an unknown account. If it skipped the KDF, "no such user"
        would answer in microseconds and enumerate every account."""
        crypto.burn_password_check("warm-up")      # builds the dummy hash once
        with mock.patch.object(crypto, "_scrypt", wraps=crypto._scrypt) as kdf:
            crypto.burn_password_check("guess")
        kdf.assert_called_once()
        password, _salt, n, r, p = kdf.call_args.args
        self.assertEqual(password, "guess")
        # The same cost as a real account's hash, or the timing still differs.
        self.assertEqual((n, r, p), (crypto.SCRYPT_N, crypto.SCRYPT_R, crypto.SCRYPT_P))


class TestScryptConcurrencyCap(unittest.TestCase):
    """Each evaluation holds 128 MiB, and the sign-in form needs no
    credentials: eight concurrent attempts took a worker to 1.1 GB."""

    def setUp(self):
        # A fresh gate per test, sized from the environment the test sets.
        for name, value in (("SCRYPT_N", 2 ** 12), ("_dummy_hash", None),
                            ("_scrypt_gate", None)):
            patcher = mock.patch.object(crypto, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _cap(self, value):
        patcher = mock.patch.dict(os.environ, {crypto.SCRYPT_CONCURRENCY_ENV: value})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_cap_comes_from_the_environment_and_is_at_least_one(self):
        for raw, want in (("", 2), ("3", 3), ("0", 1), ("-4", 1), ("many", 2)):
            with self.subTest(raw=raw), \
                    mock.patch.dict(os.environ, {crypto.SCRYPT_CONCURRENCY_ENV: raw}):
                self.assertEqual(crypto.scrypt_concurrency(), want)

    def test_no_more_than_the_cap_run_at_once(self):
        self._cap("2")
        encoded = crypto.hash_password("correct horse")
        real_scrypt = hashlib.scrypt
        running, peak = [0], [0]
        lock = threading.Lock()

        def tracked(*args, **kwargs):
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            try:
                time.sleep(0.05)   # long enough for every thread to pile up
                return real_scrypt(*args, **kwargs)
            finally:
                with lock:
                    running[0] -= 1

        start = threading.Barrier(8)

        def attempt(index):
            start.wait()
            if index % 2:
                crypto.burn_password_check("guess")
            else:
                crypto.verify_password("guess", encoded)

        crypto.burn_password_check("warm-up")    # builds the decoy hash first
        with mock.patch.object(crypto.hashlib, "scrypt", side_effect=tracked):
            threads = [threading.Thread(target=attempt, args=(i,)) for i in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
        self.assertEqual(peak[0], 2, "the cap was exceeded, or nothing ran concurrently")

    def test_an_unknown_account_waits_in_the_same_queue(self):
        """The decoy must queue like a real check. If it skipped the gate it
        would answer at once under load while real accounts waited, and the
        difference would list which emails exist."""
        self._cap("1")
        crypto.burn_password_check("warm-up")
        done = threading.Event()
        gate = crypto._gate()
        gate.acquire()           # every slot taken, as by a sign-in in flight
        try:
            thread = threading.Thread(
                target=lambda: (crypto.burn_password_check("guess"), done.set()))
            thread.start()
            self.assertFalse(done.wait(0.3), "the decoy ran without a slot")
        finally:
            gate.release()
        thread.join(timeout=10)
        self.assertTrue(done.is_set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
