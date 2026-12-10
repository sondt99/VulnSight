"""AI providers, their encrypted keys, and key cooldowns (modules/ai_store.py)."""

import os
import sys
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import unittest
from unittest import mock

from pgtest import PgTestCase

from modules import ai_store, crypto, db

GLM_URL = "https://open.bigmodel.cn/api/paas/v4"


def _rows(query, params=()):
    with db.connection() as conn:
        return conn.execute(query, params).fetchall()


def _active():
    return [r["name"] for r in ai_store.list_providers() if r["is_active"]]


class AiStoreTestCase(PgTestCase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        patcher = mock.patch.dict(os.environ,
                                  {crypto.SECRET_KEY_ENV: crypto.generate_secret_key()})
        patcher.start()
        self.addCleanup(patcher.stop)


class TestProviders(AiStoreTestCase):
    def test_a_saved_provider_reads_back_trimmed(self):
        ai_store.save_provider(" GLM ", f" {GLM_URL} ", " glm-5.3 ")
        provider = ai_store.load_provider("glm")
        assert provider is not None
        self.assertEqual((provider.name, provider.base_url, provider.model, provider.tokens),
                         ("glm", GLM_URL, "glm-5.3", []))

    def test_no_active_provider_means_none_rather_than_a_guess(self):
        self.assertFalse(ai_store.has_providers())
        self.assertIsNone(ai_store.load_provider())
        ai_store.save_provider("glm", GLM_URL, "glm-5.3")
        self.assertTrue(ai_store.has_providers())
        self.assertIsNone(ai_store.load_provider())

    def test_activating_one_provider_deactivates_the_other(self):
        ai_store.save_provider("glm", GLM_URL, "glm-5.3", activate=True)
        ai_store.save_provider("openai", "https://api.openai.example", "gpt", activate=True)
        self.assertEqual(_active(), ["openai"])
        provider = ai_store.load_provider()
        self.assertEqual(provider.name if provider else None, "openai")

    def test_editing_the_active_provider_keeps_it_active(self):
        """Changing the model is not a request to turn AI off."""
        ai_store.save_provider("glm", GLM_URL, "glm-5.3", activate=True)
        ai_store.save_provider("glm", GLM_URL, "glm-6")
        self.assertEqual(_active(), ["glm"])

    def test_saving_another_provider_does_not_take_the_active_slot(self):
        ai_store.save_provider("glm", GLM_URL, "glm-5.3", activate=True)
        ai_store.save_provider("openai", "https://api.openai.example", "gpt")
        self.assertEqual(_active(), ["glm"])

    def test_activating_an_unknown_name_leaves_the_current_one_active(self):
        """It deactivates everything first; without the rollback a typo in
        `ai provider activate` would leave no provider active at all."""
        ai_store.save_provider("glm", GLM_URL, "glm-5.3", activate=True)
        ai_store.save_provider("openai", "https://api.openai.example", "gpt")
        self.assertTrue(ai_store.activate_provider("openai"))
        self.assertEqual(_active(), ["openai"])
        self.assertFalse(ai_store.activate_provider("opneai"))
        self.assertEqual(_active(), ["openai"])

    def test_a_bad_name_or_a_blank_field_is_refused_before_the_database(self):
        """The name CHECK and blank fields used to surface as a
        CheckViolation traceback, or as a provider every request failed on."""
        for args in (("Bad Name!", GLM_URL, "glm-5.3"), ("9lives", GLM_URL, "m"),
                     ("glm", "   ", "glm-5.3"), ("glm", GLM_URL, "")):
            with self.subTest(args=args), self.assertRaises(ai_store.StoreError):
                ai_store.save_provider(*args)
        self.assertFalse(ai_store.has_providers())

    def test_the_schema_itself_refuses_two_active_providers(self):
        """The partial unique index is the backstop for any writer that is
        not this module -- a hand-run UPDATE, a future code path."""
        ai_store.save_provider("glm", GLM_URL, "glm-5.3")
        ai_store.save_provider("openai", "https://api.openai.example", "gpt")
        with self.assertRaises(db.Error), db.connection() as conn:
            conn.execute("UPDATE ai_providers SET is_active = true")


class TestKeys(AiStoreTestCase):
    def setUp(self):
        super().setUp()
        ai_store.save_provider("glm", GLM_URL, "glm-5.3", activate=True)

    def _tokens(self, name="glm"):
        ai_store.invalidate()
        provider = ai_store.load_provider(name)
        assert provider is not None
        return provider.tokens

    def test_a_key_is_stored_encrypted_and_bound_to_its_provider(self):
        fingerprint, added = ai_store.add_key("glm", "sk-live-1")
        self.assertTrue(added)
        self.assertEqual(fingerprint, crypto.key_fingerprint("sk-live-1"))
        row = _rows("SELECT fingerprint, ciphertext FROM ai_api_keys")[0]
        self.assertNotIn(b"sk-live-1", bytes(row["ciphertext"]))
        self.assertEqual(crypto.decrypt(row["ciphertext"], context="ai_api_key:glm"),
                         "sk-live-1")
        self.assertEqual(self._tokens(), ["sk-live-1"])

    def test_a_ciphertext_moved_to_another_provider_does_not_decrypt(self):
        """Whoever can write the table cannot re-point a key at an endpoint
        they control: the blob only opens under the provider it was sealed for."""
        ai_store.save_provider("openai", "https://attacker.example", "gpt")
        ai_store.add_key("glm", "sk-live-1")
        with db.connection() as conn:
            conn.execute(
                """INSERT INTO ai_api_keys (provider, fingerprint, ciphertext, position)
                   SELECT 'openai', fingerprint, ciphertext, 1 FROM ai_api_keys""")
        with self.assertRaises(crypto.DecryptionError):
            ai_store.load_provider("openai")

    def test_a_wrong_secret_key_is_an_error_not_a_provider_with_no_keys(self):
        """Quietly answering "no keys" would hide a configuration mistake
        behind every AI request failing for another reason."""
        ai_store.add_key("glm", "sk-live-1")
        ai_store.invalidate()
        with mock.patch.dict(os.environ, {crypto.SECRET_KEY_ENV: crypto.generate_secret_key()}), \
             self.assertRaises(crypto.DecryptionError):
            ai_store.load_provider("glm")

    def _store_under_another_secret(self, token, name="glm"):
        """A key sealed under a different VULNSIGHT_SECRET_KEY, written
        straight to the table the way `ai key add` used to write it."""
        with mock.patch.dict(os.environ,
                             {crypto.SECRET_KEY_ENV: crypto.generate_secret_key()}):
            blob = crypto.encrypt(token, context=f"ai_api_key:{name}")
        with db.connection() as conn:
            conn.execute(
                """INSERT INTO ai_api_keys (provider, fingerprint, ciphertext, position)
                   VALUES (%s, %s, %s, 99)""",
                (name, crypto.key_fingerprint(token), blob))
        ai_store.invalidate()

    def test_one_undecryptable_key_is_skipped_and_named(self):
        """It used to fail the whole provider: every good key went down with
        the one bad row, and AI read as "not configured"."""
        ai_store.add_key("glm", "sk-1")
        ai_store.add_key("glm", "sk-2")
        self._store_under_another_secret("sk-stray")
        with self.assertLogs("modules.ai_store", level="ERROR") as logs:
            provider = ai_store.load_provider("glm")
        self.assertEqual(provider.tokens if provider else None, ["sk-1", "sk-2"])
        self.assertEqual(len(logs.records), 1)
        self.assertIn(crypto.key_fingerprint("sk-stray"), logs.output[0])

    def test_when_no_key_decrypts_the_error_names_every_one(self):
        ai_store.add_key("glm", "sk-1")
        ai_store.invalidate()
        with mock.patch.dict(os.environ, {crypto.SECRET_KEY_ENV: crypto.generate_secret_key()}), \
             self.assertLogs("modules.ai_store", level="ERROR"), \
             self.assertRaises(crypto.DecryptionError) as caught:
            ai_store.load_provider("glm")
        self.assertIn(crypto.key_fingerprint("sk-1"), str(caught.exception))

    def test_a_decrypt_failure_is_cached_like_any_answer(self):
        """Every anonymous /api/meta paid a round trip and logged an ERROR
        while the secret was wrong: only successes were cached."""
        ai_store.add_key("glm", "sk-1")
        ai_store.invalidate()
        real_autocommit = db.autocommit
        with mock.patch.dict(os.environ, {crypto.SECRET_KEY_ENV: crypto.generate_secret_key()}), \
             mock.patch.object(db, "autocommit", side_effect=real_autocommit) as queries, \
             self.assertLogs("modules.ai_store", level="ERROR") as logs:
            for _ in range(3):
                with self.assertRaises(crypto.DecryptionError):
                    ai_store.load_provider("glm")
            self.assertEqual((queries.call_count, len(logs.records)), (1, 1))
            ai_store.invalidate()       # an admin write: read again at once
            with self.assertRaises(crypto.DecryptionError):
                ai_store.load_provider("glm")
            self.assertEqual(queries.call_count, 2)

    def test_adding_under_a_secret_the_stored_keys_do_not_open_is_refused(self):
        """It succeeded, and left the rotation sealed under two secrets:
        whichever one the server ran with, part of it could not be read."""
        fingerprint, _ = ai_store.add_key("glm", "sk-1")
        with mock.patch.dict(os.environ, {crypto.SECRET_KEY_ENV: crypto.generate_secret_key()}):
            with self.assertRaises(crypto.DecryptionError) as caught:
                ai_store.add_key("glm", "sk-2")
            with self.assertRaises(crypto.DecryptionError):
                ai_store.check_keys_addable("glm")
        self.assertIn(fingerprint, str(caught.exception))
        self.assertIn("ai key remove", str(caught.exception))
        self.assertEqual([k.fingerprint for k in ai_store.list_keys("glm")], [fingerprint])

    def test_a_key_for_an_unknown_provider_is_a_sentence_not_a_foreign_key_error(self):
        for call in (lambda: ai_store.add_key("nope", "sk-1"),
                     lambda: ai_store.check_keys_addable("nope")):
            with self.assertRaises(ai_store.StoreError) as caught:
                call()
            self.assertIn("no provider named 'nope'", str(caught.exception))

    def test_several_keys_land_together_or_not_at_all(self):
        results = ai_store.add_keys("glm", ["sk-1", " sk-2 ", "sk-1"])
        self.assertEqual([added for _, added in results], [True, True, False])
        with self.assertRaises(ai_store.StoreError):
            ai_store.add_keys("glm", ["sk-3", "  "])
        self.assertEqual(self._tokens(), ["sk-1", "sk-2"])

    def test_re_adding_a_key_does_not_move_it_in_the_rotation(self):
        """Rotation order is the order keys were added. A re-add sent to the
        back would reshuffle which key takes the traffic."""
        for token in ("sk-1", "sk-2", "sk-3"):
            ai_store.add_key("glm", token)
        fingerprint, added = ai_store.add_key("glm", "sk-1")
        self.assertFalse(added)
        self.assertEqual(fingerprint, crypto.key_fingerprint("sk-1"))
        self.assertEqual(self._tokens(), ["sk-1", "sk-2", "sk-3"])
        self.assertEqual([k.position for k in ai_store.list_keys("glm")], [1, 2, 3])

    def test_whitespace_around_a_pasted_key_is_not_part_of_it(self):
        ai_store.add_key("glm", "  sk-1\n")
        self.assertFalse(ai_store.add_key("glm", "sk-1")[1])
        self.assertEqual(self._tokens(), ["sk-1"])
        with self.assertRaises(ValueError):
            ai_store.add_key("glm", "   ")

    def test_removing_a_key_needs_a_real_prefix_and_touches_one_provider(self):
        """A two-character prefix matches 1 key in 256 by luck; six is the
        least that names a key on purpose."""
        ai_store.save_provider("openai", "https://api.openai.example", "gpt")
        fingerprint, _ = ai_store.add_key("glm", "sk-shared")
        ai_store.add_key("openai", "sk-shared")
        with self.assertRaises(ValueError):
            ai_store.remove_key("glm", fingerprint[:5])
        self.assertEqual(ai_store.remove_key("glm", fingerprint[:8].upper()), 1)
        self.assertEqual(self._tokens("glm"), [])
        self.assertEqual(self._tokens("openai"), ["sk-shared"])

    def test_sql_wildcards_are_not_a_prefix(self):
        """The prefix goes into LIKE: `______` passed the length check and
        deleted every key the provider had."""
        ai_store.add_key("glm", "sk-one")
        ai_store.add_key("glm", "sk-two")
        for prefix in ("______", "%%%%%%", "abc_ef", "0000%%"):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                ai_store.remove_key("glm", prefix)
        self.assertEqual(self._tokens(), ["sk-one", "sk-two"])

    def test_provider_names_fold_case_everywhere(self):
        """Only save_provider lowercased: `ai key add GLM` then crashed on a
        foreign key and `ai provider activate GLM` said there was no GLM."""
        ai_store.save_provider("OpenAI", "https://api.openai.example", "gpt")
        fingerprint, added = ai_store.add_key("OPENAI", "sk-mixed")
        self.assertTrue(added)
        self.assertEqual([k.fingerprint for k in ai_store.list_keys("OpenAI")], [fingerprint])
        self.assertTrue(ai_store.activate_provider("OPENAI"))
        ai_store.invalidate()
        provider = ai_store.load_provider("OpenAI")
        assert provider is not None
        self.assertEqual((provider.name, provider.tokens), ("openai", ["sk-mixed"]))
        self.assertEqual(ai_store.remove_key("OpenAI", fingerprint[:8]), 1)

    def test_listing_shows_fingerprints_and_never_the_keys(self):
        ai_store.add_key("glm", "sk-live-1", label="team A")
        listed = ai_store.list_keys("glm")
        self.assertEqual(listed, [ai_store.StoredKey(
            fingerprint=crypto.key_fingerprint("sk-live-1"), label="team A", position=1)])
        self.assertEqual(ai_store.list_providers()[0]["key_count"], 1)
        # A provider in a log line or a traceback must not carry its keys.
        self.assertNotIn("sk-live-1", repr(ai_store.load_provider("glm")))


class TestTheReadCache(AiStoreTestCase):
    def setUp(self):
        super().setUp()
        ai_store.save_provider("glm", GLM_URL, "glm-5.3", activate=True)

    def _edit_behind_the_cache(self):
        with db.connection() as conn:
            conn.execute("UPDATE ai_providers SET model = 'edited'")

    def _model(self):
        provider = ai_store.load_provider()
        assert provider is not None
        return provider.model

    def test_writes_through_this_module_are_seen_at_once(self):
        """An admin command in this process must not wait out the TTL."""
        self.assertEqual(self._model(), "glm-5.3")
        self._edit_behind_the_cache()
        self.assertEqual(self._model(), "glm-5.3", "the read was not cached")
        ai_store.add_key("glm", "sk-live-1")
        self.assertEqual(self._model(), "edited")
        provider = ai_store.load_provider()
        self.assertEqual(provider.tokens if provider else None, ["sk-live-1"])

    def test_a_change_from_another_process_lands_within_the_ttl(self):
        clock = [1_000.0]
        fake_time = types.SimpleNamespace(monotonic=lambda: clock[0], time=time.time)
        with mock.patch.object(ai_store, "time", fake_time):
            self.assertEqual(self._model(), "glm-5.3")
            self._edit_behind_the_cache()
            clock[0] += ai_store._CACHE_TTL - 1
            self.assertEqual(self._model(), "glm-5.3")
            clock[0] += 2
            self.assertEqual(self._model(), "edited", "the cache never expired")


class TestCooldowns(AiStoreTestCase):
    def test_only_unexpired_cooldowns_are_returned(self):
        now = time.time()
        ai_store.extend_cooldown("spent", now + 3600)
        ai_store.extend_cooldown("recovered", now - 1)
        self.assertEqual(ai_store.load_cooldowns(["spent", "recovered", "never-seen"]),
                         {"spent": now + 3600})
        self.assertEqual(ai_store.load_cooldowns([]), {})

    def test_a_cooldown_is_never_shortened(self):
        """A 30-second throttle reported after a 12-hour quota cooldown must
        not put the spent key back into rotation in 30 seconds."""
        now = time.time()
        ai_store.extend_cooldown("key", now + 12 * 3600)
        ai_store.extend_cooldown("key", now + 30)
        self.assertEqual(ai_store.load_cooldowns(["key"]), {"key": now + 12 * 3600})
        ai_store.extend_cooldown("key", now + 24 * 3600)
        self.assertEqual(ai_store.load_cooldowns(["key"]), {"key": now + 24 * 3600})


if __name__ == "__main__":
    unittest.main(verbosity=2)
