"""Independent Floci identity and network boundaries, using local SDK fixtures."""
from copy import deepcopy
import unittest
from unittest.mock import MagicMock, patch

from app.collectors import floci_ecr as ecr

API = 'http://127.0.0.1:14586'
REGISTRY = 'http://127.0.0.1:15120'
REPO = 'csle-p0/demo'
DIGEST = 'sha256:' + 'a' * 64
REGISTRY_ID = '000000000000'
REPOSITORY = {'registryId': REGISTRY_ID, 'repositoryName': REPO,
              'repositoryArn': 'arn:aws:ecr:us-east-1:000000000000:repository/csle-p0/demo',
              'repositoryUri': 'localhost:14586/000000000000/us-east-1/csle-p0/demo'}
DETAIL = {'registryId': REGISTRY_ID, 'repositoryName': REPO, 'imageDigest': DIGEST, 'imageTags': ['v2', 'v1']}


class SyncTests(unittest.TestCase):
    def setUp(self):
        self.client = MagicMock()
        self.client.describe_repositories.return_value = {'repositories': [deepcopy(REPOSITORY)]}
        self.client.describe_images.return_value = {'imageDetails': [deepcopy(DETAIL)]}
        self.factory = self.enterContext(patch.object(ecr, '_client'))
        self.factory.return_value = self.client
        self.resolve = self.enterContext(patch.object(ecr, 'resolve'))

    def test_digest_filtered_detail_can_omit_aliases_in_floci(self):
        self.client.describe_images.return_value = {'imageDetails': [dict(DETAIL, imageTags=[])]}
        self.client.list_images.side_effect = [
            {'imageIds': [{'imageDigest': 'sha256:' + 'b' * 64, 'imageTag': 'unrelated'}], 'nextToken': 'page2'},
            {'imageIds': [{'imageDigest': DIGEST, 'imageTag': 'p0'}]},
        ]
        self.assertEqual(self.sync()['tags'], ['p0'])

    def sync(self):
        return ecr.sync_image(API, REGISTRY, REPO, DIGEST, 'linux/arm64')

    def test_detail_identity(self):
        for key in ('registryId', 'repositoryName', 'imageDigest'):
            with self.subTest(key=key):
                self.client.describe_images.return_value = {'imageDetails': [dict(DETAIL, **{key: 'wrong'})]}
                with self.assertRaises(ValueError):
                    self.sync()
        self.resolve.assert_not_called()

    def test_repository_identity(self):
        for key in ('registryId', 'repositoryName', 'repositoryArn', 'repositoryUri'):
            with self.subTest(key=key):
                self.client.describe_repositories.return_value = {'repositories': [dict(REPOSITORY, **{key: 'foreign'})]}
                with self.assertRaises(ValueError):
                    self.sync()
        self.resolve.assert_not_called()

    def test_immutable_reference_and_resolution(self):
        resolution = {'index_digest': DIGEST, 'manifest_digest': 'sha256:' + 'b' * 64}
        self.resolve.return_value = resolution
        self.client.list_images.return_value = {'imageIds': [{'imageDigest': DIGEST, 'imageTag': tag} for tag in ('v2', 'v1')]}
        receipt = self.sync()
        self.assertEqual((receipt['tags'], receipt['requested_digest'], receipt['resolution']), (['v1', 'v2'], DIGEST, resolution))
        self.assertEqual(receipt['provenance'], 'emulated_aws_ecr')
        self.assertTrue(receipt['observed_at'].endswith('Z'))
        self.resolve.assert_called_once_with('127.0.0.1:15120/000000000000/us-east-1/csle-p0/demo@' + DIGEST, REGISTRY, 'linux/arm64')
        self.client.describe_images.assert_called_once_with(registryId=REGISTRY_ID, repositoryName=REPO, imageIds=[{'imageDigest': DIGEST}])

    def test_invalid_request_before_any_client(self):
        for api, reg, repo, digest, platform in [
            ('https://aws.example:443', REGISTRY, REPO, DIGEST, 'linux/arm64'),
            (API, 'http://127.0.0.1:15120@remote.example:80', REPO, DIGEST, 'linux/arm64'),
            (API + '/%0a', REGISTRY, REPO, DIGEST, 'linux/arm64'),
            (API, REGISTRY, '../demo', DIGEST, 'linux/arm64'),
            (API, REGISTRY, REPO, 'latest', 'linux/arm64'),
            (API, REGISTRY, REPO, DIGEST, 'linux//arm64'),
        ]:
            with self.subTest(api=api, reg=reg, repo=repo, digest=digest, platform=platform), self.assertRaises(ValueError):
                ecr.sync_image(api, reg, repo, digest, platform)
        self.factory.assert_not_called()

    def test_incomplete_or_ambiguous_detail(self):
        for response in ({'imageDetails': []}, {'imageDetails': [DETAIL, DETAIL]}, {'imageDetails': [DETAIL], 'nextToken': 'again'}):
            self.client.describe_images.return_value = response
            with self.subTest(response=response), self.assertRaises(ValueError):
                self.sync()
        self.resolve.assert_not_called()

    def test_bad_tags_and_conflicting_listings(self):
        for tags in (False, {}, ['bad:tag'], ['x', 'x'], ['x'] * 1001):
            self.client.describe_images.return_value = {'imageDetails': [dict(DETAIL, imageTags=tags)]}
            with self.subTest(tags=type(tags)), self.assertRaises(ValueError):
                self.sync()
        self.client.describe_images.return_value = {'imageDetails': [DETAIL]}
        match = {'imageDigest': DIGEST, 'imageTag': 'v1'}
        for page in ({'imageIds': []}, {'imageIds': [match]}, {'imageIds': [match, dict(match, imageDigest='sha256:'+'b'*64)]},
                     {'imageIds': [match], 'nextToken': 'repeated'}, {'imageIds': [match] * 501},
                     {'imageIds': [{'imageDigest': 42}]}, {'imageIds': [match], 'nextToken': False}):
            self.client.list_images.return_value = page
            with self.subTest(page_shape=list(page)), self.assertRaises(ValueError):
                self.sync()
        self.resolve.assert_not_called()

    def test_untagged_and_oci_failure(self):
        self.client.describe_images.return_value = {'imageDetails': [dict(DETAIL, imageTags=[])]}
        self.client.list_images.return_value = {'imageIds': [{'imageDigest': DIGEST}]}
        self.assertEqual(self.sync()['tags'], [])
        self.resolve.side_effect = ValueError('registry digest mismatch')
        with self.assertRaisesRegex(ValueError, 'registry digest mismatch'):
            self.sync()


class TransportTests(unittest.TestCase):
    def test_sdk_uses_local_credentials_endpoint_and_bounded_json(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import os
        import threading

        requests = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']))
                requests.append((self.path, self.headers['Authorization'], self.headers['X-Amz-Security-Token']))
                self.send_response(self.server.status)
                if self.server.status == 307:
                    self.send_header('Location', '/redirected')
                self.end_headers()
                self.wfile.write(self.server.body)

        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            endpoint = 'http://127.0.0.1:' + str(server.server_port)
            try:
                env = {'AWS_PROFILE': 'absent-profile', 'AWS_CONFIG_FILE': '/absent',
                       'AWS_ACCESS_KEY_ID': 'host-credential', 'AWS_SESSION_TOKEN': 'host-token',
                       'AWS_ENDPOINT_URL_ECR': 'https://example.invalid', 'HTTP_PROXY': 'http://127.0.0.1:1'}
                with patch.dict(os.environ, env), ecr.closing(ecr._client(endpoint)) as client:
                    for body, status, success in [(b'{"repositories":[]}', 200, True),
                                                  (b'{"repositories":[],"repositories":[]}', 200, False),
                                                  (b'{"repositories":""}', 200, False),
                                                  (b'{"repositories":[1]}', 200, False),
                                                  (b' ' * (ecr.API_LIMIT + 1), 200, False),
                                                  (b'{}', 307, False)]:
                        server.body, server.status = body, status
                        if success:
                            self.assertEqual(client.describe_repositories()['repositories'], [])
                        else:
                            with self.assertRaises(ValueError):
                                client.describe_repositories()
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(len(requests), 6)
        for path, signature, token in requests:
            self.assertEqual((path, token), ('/', 'test'))
            self.assertIn('Credential=test/', signature)
