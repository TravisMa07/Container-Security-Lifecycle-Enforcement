"""Content identity and persistence of observed registry evidence."""
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from app.store.registry import RegistryStore


def observed(digit, at):
    digest = 'sha256:' + digit * 64
    return {
        'provenance': 'emulated_aws_ecr',
        'api_url': 'http://127.0.0.1:14586',
        'registry_url': 'http://127.0.0.1:15120',
        'observed_at': at,
        'repository': 'csle/demo',
        'tags': ['release'],
        'requested_digest': digest,
        'resolution': {
            'manifest_digest': digest,
            'config_digest': 'sha256:' + 'f' * 64,
            'platform': 'linux/arm64',
            'index_digest': None,
        },
    }


class RegistryStoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / 'evidence.sqlite3'
        self.first = observed('1', '2026-11-01T00:00:00Z')

    def test_replay_and_content_identity_after_restart(self):
        canonical = json.dumps(self.first, sort_keys=True, separators=(',', ':')).encode()
        expected = dict(self.first, receipt_id='sha256:' + hashlib.sha256(canonical).hexdigest())
        with RegistryStore(self.database) as store:
            self.assertEqual(store.save_receipt(self.first), expected)
            self.assertEqual(store.save_receipt(dict(reversed(self.first.items()))), expected)
        with RegistryStore(self.database) as store:
            self.assertEqual(store.list_receipts(), [expected])

    def test_tag_move_and_repeat_observation_keep_distinct_receipts(self):
        later = observed('2', '2026-11-02T00:00:00Z')
        last = observed('2', '2026-11-03T00:00:00Z')
        with RegistryStore(self.database) as store:
            records = [store.save_receipt(row) for row in [self.first, later, last]]
            self.assertCountEqual(store.list_receipts(), records)
        with RegistryStore(self.database) as store:
            self.assertEqual(len({row['receipt_id'] for row in store.list_receipts()}), 3)
            self.assertEqual(store.list_receipts(), sorted(records, key=lambda row: row['receipt_id']))

    def test_corrupt_existing_payload_rejects_both_listing_and_replay(self):
        with RegistryStore(self.database) as store:
            receipt = store.save_receipt(self.first)
            for stmt in ['DELETE FROM registry_receipts', 'UPDATE registry_receipts SET payload=payload']:
                with self.assertRaises(sqlite3.IntegrityError):
                    store.connection.execute(stmt)
            # Simulate media corruption by replacing the DB row below the store boundary.
            conn = store.connection
            trigger = conn.execute("SELECT name FROM sqlite_master WHERE tbl_name='registry_receipts' "
                                   "AND type='trigger' AND upper(sql) LIKE '%BEFORE UPDATE%'").fetchone()[0]
            conn.execute(f'DROP TRIGGER "{trigger}"')
            conn.execute("UPDATE registry_receipts SET payload='{}' WHERE receipt_id=?", (receipt['receipt_id'],))
            with self.assertRaises(ValueError):
                store.list_receipts()
            with self.assertRaises(ValueError):
                store.save_receipt(self.first)

    def test_reserved_id_and_wrong_provenance_fail_before_persistence(self):
        with RegistryStore(self.database) as store:
            for fields in ({'receipt_id': 'provided'}, {'provenance': 'aws_ecr'}):
                with self.assertRaises(ValueError):
                    store.save_receipt(dict(self.first, **fields))
            self.assertEqual(store.list_receipts(), [])

    def test_failed_insert_rolls_back_and_retry_preserves_first_observation(self):
        with RegistryStore(self.database) as store:
            first = store.save_receipt(self.first)
            store.connection.execute(
                "CREATE TRIGGER fail_insert AFTER INSERT ON registry_receipts "
                "BEGIN SELECT RAISE(FAIL, 'simulated write failure'); END"
            )
            later = observed('2', '2026-11-02T00:00:00Z')
            with self.assertRaises(sqlite3.IntegrityError):
                store.save_receipt(later)
            self.assertEqual(store.list_receipts(), [first])
            store.connection.execute('DROP TRIGGER fail_insert')
            second = store.save_receipt(later)
            self.assertCountEqual(store.list_receipts(), [first, second])
