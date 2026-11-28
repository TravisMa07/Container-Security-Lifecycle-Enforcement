"""Read a digest-scoped inventory receipt from the pinned local Floci ECR profile."""
from contextlib import closing
from datetime import datetime, timezone
from io import BytesIO
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, Request

import boto3
from botocore.awsrequest import AWSResponse
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.loaders import Loader
from botocore.session import Session
from urllib3.response import HTTPResponse

from app.collectors.oci import DIGEST, _NoRedirect, endpoint_url, resolve
from app.collectors.trivy import load_document, parse_image_ref

ACCOUNT = '000000000000'
REGION = 'us-east-1'
API_LIMIT = 1024 * 1024
TAG = re.compile(r'[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}')


def _origin(value):
    # Canonical authorities keep userinfo, control characters and URL parser
    # normalization out of the API and registry paths. The OCI CLI uses IPv4.
    if not isinstance(value, str) or not re.fullmatch(r'http://(?:localhost|127(?:\.[0-9]{1,3}){3}):[1-9][0-9]{0,4}/?', value):
        raise ValueError('explicit IPv4 loopback HTTP endpoint required')
    return endpoint_url(value)


def _bounded_transport(api_url):
    opener = build_opener(ProxyHandler({}), _NoRedirect())

    def send(request, **kwargs):
        if request.url != api_url + '/' or request.method != 'POST':
            raise ValueError('ECR SDK changed the explicit endpoint or method')
        req = Request(request.url, data=request.body, headers=dict(request.headers), method='POST')
        try:
            with opener.open(req, timeout=10) as response:
                raw = response.read(API_LIMIT + 1)
                headers = dict(response.headers)
                status = response.status
        except (HTTPError, URLError, OSError) as error:
            raise RuntimeError('local Floci ECR request failed') from error
        # Validate the bounded JSON before the SDK deserializes modeled fields.
        document = load_document(raw, API_LIMIT)
        if not isinstance(document, dict):
            raise ValueError('invalid ECR response document')
        for key in ('repositories', 'imageDetails', 'imageIds'):
            if key in document:
                rows = document[key]
                if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                    raise ValueError('invalid ECR response rows')
                if any('imageTags' in row and not isinstance(row['imageTags'], list) for row in rows):
                    raise ValueError('invalid ECR tag list')
        if 'nextToken' in document and document['nextToken'] is not None and not isinstance(document['nextToken'], str):
            raise ValueError('invalid ECR pagination token')
        body = HTTPResponse(body=BytesIO(raw), preload_content=False)
        return AWSResponse(request.url, status, headers, body)
    return send


def _client(api_url):
    session = Session()
    settings = session.get_component('config_store')
    for key, value in {'config_file': os.devnull, 'credentials_file': os.devnull, 'profile': None}.items():
        settings.set_config_variable(key, value)
    session.register_component('data_loader', Loader([Loader.BUILTIN_DATA_PATH], include_default_search_paths=False))
    sdk = boto3.Session(botocore_session=session, region_name=REGION,
                        aws_access_key_id='test', aws_secret_access_key='test', aws_session_token='test')
    config = Config(proxies={}, retries={'total_max_attempts': 1}, signature_version='v4',
                    ignore_configured_endpoint_urls=True, defaults_mode='legacy')
    client = sdk.client('ecr', endpoint_url=api_url, config=config)
    client.meta.events.register_first('before-send.ecr.*', _bounded_transport(api_url))
    return client


def _single(response, key):
    rows = response.get(key)
    if response.get('nextToken') is not None or not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise ValueError('expected one complete ECR ' + key + ' response')
    return rows[0]


def _listed_tags(client, repository, digest):
    # Floci's digest-filtered DescribeImages omits aliases. ListImages gives
    # the observed tag-to-digest associations; reject incomplete enumerations.
    params = {'registryId': ACCOUNT, 'repositoryName': repository, 'maxResults': 500}
    seen_tokens = set()
    aliases = {}
    found = False
    for _ in range(20):
        page = client.list_images(**params)
        rows = page.get('imageIds')
        if not isinstance(rows, list) or len(rows) > 500:
            raise ValueError('invalid ECR image listing')
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get('imageDigest'), str) or not DIGEST.fullmatch(row['imageDigest']):
                raise ValueError('invalid listed ECR digest')
            listed = row['imageDigest']
            found |= listed == digest
            if 'imageTag' in row:
                tag = row['imageTag']
                if not isinstance(tag, str) or not TAG.fullmatch(tag) or aliases.setdefault(tag, listed) != listed:
                    raise ValueError('invalid or conflicting listed ECR tag')
        token = page.get('nextToken')
        if token is None:
            if not found:
                raise ValueError('requested digest missing from ECR image listing')
            return sorted(tag for tag, listed in aliases.items() if listed == digest)
        if not isinstance(token, str) or not 1 <= len(token) <= 4096 or token in seen_tokens:
            raise ValueError('invalid ECR pagination token')
        seen_tokens.add(token)
        params['nextToken'] = token
    raise ValueError('ECR image listing exceeds page limit')


def sync_image(api_url, registry_url, repository, digest, platform):
    api_url = _origin(api_url)
    registry_url = _origin(registry_url)
    if not isinstance(repository, str) or not 2 <= len(repository) <= 256 or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ValueError('valid ECR repository and immutable digest required')
    backing_path = f'{ACCOUNT}/{REGION}/{repository}'
    reference = f'{urlsplit(registry_url).netloc}/{backing_path}@{digest}'
    parse_image_ref(reference)
    if not isinstance(platform, str) or not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}(?:/[a-z0-9][a-z0-9._-]{0,63}){1,2}', platform):
        raise ValueError('invalid OCI platform')
    try:
        with closing(_client(api_url)) as client:
            repo = _single(client.describe_repositories(registryId=ACCOUNT, repositoryNames=[repository]), 'repositories')
            arn = f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{repository}'
            port = urlsplit(api_url).port
            local_names = {urlsplit(api_url).netloc, f'localhost:{port}', f'127.0.0.1:{port}'}
            uris = {name + '/' + backing_path for name in local_names}
            if (repo.get('registryId') != ACCOUNT or repo.get('repositoryName') != repository
                    or repo.get('repositoryArn') != arn or not isinstance(repo.get('repositoryUri'), str) or repo['repositoryUri'] not in uris):
                raise ValueError('ECR repository identity mismatch')
            detail = _single(client.describe_images(registryId=ACCOUNT, repositoryName=repository,
                                                    imageIds=[{'imageDigest': digest}]), 'imageDetails')
            if detail.get('registryId') != ACCOUNT or detail.get('repositoryName') != repository or detail.get('imageDigest') != digest:
                raise ValueError('ECR image identity mismatch')
            detail_tags = detail.get('imageTags', [])
            if (not isinstance(detail_tags, list) or len(detail_tags) > 1000
                    or any(not isinstance(tag, str) or not TAG.fullmatch(tag) for tag in detail_tags)
                    or len(set(detail_tags)) != len(detail_tags)):
                raise ValueError('invalid ECR tag list')
            tags = _listed_tags(client, repository, digest)
            if detail_tags and sorted(detail_tags) != tags:
                raise ValueError('ECR image tag observations conflict')
    except (TypeError, OverflowError, AttributeError) as error:
        raise ValueError('invalid ECR response fields') from error
    except (BotoCoreError, ClientError) as error:
        raise RuntimeError('local Floci ECR request failed') from error
    resolution = resolve(reference, registry_url, platform)
    return {'provenance': 'emulated_aws_ecr', 'observed_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
            'api_url': api_url, 'registry_url': registry_url, 'region': REGION, 'registry_id': ACCOUNT,
            'repository': repository, 'repository_uri': repo['repositoryUri'], 'requested_digest': digest,
            'tags': tags, 'resolution': resolution}
