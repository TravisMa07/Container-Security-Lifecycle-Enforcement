"""The host-side build tag belongs to one push and must not displace an existing tag."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'integration'))
from p4_fresh import owned_image_tag

TAG = 'localhost:12345/000000000000/us-east-1/csle-p4/demo:fixed'
PIN = 'sha256:' + 'a' * 64
OTHER = 'sha256:' + 'b' * 64


class ImageTagTests(unittest.TestCase):
    def setUp(self):
        self.state = None
        self.removed = []

        def run(args):
            if 'ls' in args:
                return (self.state or '').encode()
            if 'rm' in args:
                self.removed.append(args[-1])
                self.state = None
                return b''
            self.fail(str(args))

        self.recorder = Mock(run=run)

    def guard(self):
        return owned_image_tag(self.recorder, ['docker'], TAG, {PIN})

    def test_existing_tag_is_preserved_even_when_pinned(self):
        self.state = PIN
        with self.assertRaises(ValueError):
            with self.guard():
                self.fail('should refuse before load')
        self.assertEqual(self.removed, [])

    def test_owned_tag_cleaned_after_failed_push(self):
        with self.assertRaisesRegex(RuntimeError, 'push'):
            with self.guard() as verify:
                self.state = PIN
                verify()
                raise RuntimeError('push failed')
        self.assertEqual(self.removed, [TAG])

    def test_replacement_is_preserved(self):
        with self.assertRaises(ValueError):
            with self.guard() as verify:
                self.state = PIN
                verify()
                self.state = OTHER
        self.assertEqual(self.removed, [])
