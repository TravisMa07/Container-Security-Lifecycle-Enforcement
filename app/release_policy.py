"""Strict release policy and scoped exception declarations for the local gate."""
from pathlib import Path
import re
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from app.collectors.oci import endpoint_url
from app.collectors.trivy import load_document
from app.models import (
    Digest, Identifier, Record, Text, Timestamp, canonical_json, sha256_bytes, unique,
)

POLICY_MAX_BYTES = 1024 * 1024


def local_authority(value: str) -> str:
    # Match the P1 image-reference grammar, which supports IPv4 and localhost.
    # Require canonical decimal ports so an allowlist has one exact spelling.
    if not re.fullmatch(r'(?:localhost|127(?:\.[0-9]{1,3}){3}):[1-9][0-9]{0,4}', value):
        raise ValueError('expected an exact local registry authority')
    endpoint_url('http://' + value)
    return value


RegistryAuthority = Annotated[str, AfterValidator(local_authority)]
AgeSeconds = Annotated[int, Field(gt=0, le=2147483647)]
BlockedSeverity = Literal['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']


class ReleaseException(Record):
    exception_id: Identifier
    image_digest: Digest
    finding_id: Digest
    policy_version: Identifier
    owner: Identifier
    approver: Identifier
    justification: Text
    expires_at: Timestamp

    @model_validator(mode='after')
    def separate_principals(self):
        if self.owner.strip().casefold() == self.approver.strip().casefold():
            raise ValueError('exception owner and approver must be distinct')
        return self


class ReleasePolicy(Record):
    schema_version: Literal['1']
    policy_id: Identifier
    policy_version: Identifier
    allowed_registries: Annotated[list[RegistryAuthority], Field(min_length=1, max_length=1000), AfterValidator(unique)]
    scanner_version: Identifier
    scan_max_age_seconds: AgeSeconds
    db_max_age_seconds: AgeSeconds
    blocked_severities: Annotated[list[BlockedSeverity], Field(max_length=4), AfterValidator(unique)]
    exceptions: Annotated[list[ReleaseException], Field(max_length=1000)]

    @model_validator(mode='after')
    def scoped_exceptions(self):
        ids = set()
        scopes = set()
        for exception in self.exceptions:
            if exception.policy_version != self.policy_version:
                raise ValueError('exception is for a different policy version')
            scope = (exception.image_digest, exception.finding_id)
            if exception.exception_id in ids or scope in scopes:
                raise ValueError('duplicate exception identity or scope')
            ids.add(exception.exception_id)
            scopes.add(scope)
        return self

    @property
    def policy_hash(self) -> str:
        return sha256_bytes(canonical_json(self.model_dump()).encode())


def load_policy(path: str | Path) -> ReleasePolicy:
    with Path(path).open('rb') as stream:
        data = load_document(stream.read(POLICY_MAX_BYTES + 1), POLICY_MAX_BYTES)
    return ReleasePolicy.model_validate(data)
