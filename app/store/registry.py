"""Persist content-addressed observations from the local Floci collector."""

import json

from app.models import canonical_json, sha256_bytes
from app.store.db import Store


def _validate_envelope(receipt):
    if not isinstance(receipt, dict) or receipt.get('provenance') != 'emulated_aws_ecr':
        raise ValueError('an emulated ECR observation is required')
    if 'receipt_id' in receipt:
        raise ValueError('registry receipt ID is derived from observation bytes')


class RegistryStore(Store):
    def save_receipt(self, receipt):
        """Record a completed observation, verifying any identical-ID row on replay."""
        _validate_envelope(receipt)
        payload = canonical_json(receipt)
        receipt_id = sha256_bytes(payload.encode())
        self._ensure_ready()
        self.connection.execute('BEGIN IMMEDIATE')
        try:
            self.connection.execute(
                'INSERT INTO registry_receipts(receipt_id, payload) VALUES(?, ?) '
                'ON CONFLICT(receipt_id) DO NOTHING', (receipt_id, payload)
            )
            row = self.connection.execute(
                'SELECT payload FROM registry_receipts WHERE receipt_id=?', (receipt_id,)
            ).fetchone()
            if row is None or row['payload'] != payload:
                raise ValueError('stored registry receipt conflicts with observation')
            self.connection.execute('COMMIT')
        except BaseException:
            self.connection.execute('ROLLBACK')
            raise
        return dict(receipt, receipt_id=receipt_id)

    def list_receipts(self):
        self._ensure_ready()
        receipts = []
        for row in self.connection.execute('SELECT receipt_id, payload FROM registry_receipts ORDER BY receipt_id'):
            payload = row['payload']
            if not isinstance(payload, str) or sha256_bytes(payload.encode()) != row['receipt_id']:
                raise ValueError('registry receipt integrity check failed')
            receipt = json.loads(payload)
            _validate_envelope(receipt)
            if canonical_json(receipt) != payload:
                raise ValueError('stored registry receipt is not canonical')
            receipts.append(dict(receipt, receipt_id=row['receipt_id']))
        return receipts
