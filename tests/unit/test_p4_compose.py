"""Fresh P4 startup must reject unexpected published bindings or identities."""
from copy import deepcopy
import unittest

from scripts.p4_compose import validate_service


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.info = {
            'Image': 'sha256:' + 'a' * 64, 'State': {'Running': True},
            'NetworkSettings': {
                'Ports': {'5000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '16000'}]},
                'Networks': {'csle-p0-cis': {'IPAddress': '172.26.0.5'}},
            },
        }

    def validate(self, info):
        return validate_service(info, self.info['Image'], 5000, 16000)

    def test_expected_loopback_network_and_identity(self):
        self.assertEqual(self.validate(self.info), '172.26.0.5')

    def test_fail_on_extra_public_port_or_binding(self):
        for extra in ('port', 'binding'):
            info = deepcopy(self.info)
            wildcard = {'HostIp': '0.0.0.0', 'HostPort': '16001'}
            ports = info['NetworkSettings']['Ports']
            if extra == 'port':
                ports['5001/tcp'] = [wildcard]
            else:
                ports['5000/tcp'].append(wildcard)
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.validate(info)

    def test_fail_if_wrong_image_network_or_state(self):
        for change in ('image', 'network', 'running', 'address'):
            info = deepcopy(self.info)
            if change == 'image':
                info['Image'] = 'sha256:' + 'b' * 64
            if change == 'network':
                info['NetworkSettings']['Networks'] = {}
            if change == 'running':
                info['State']['Running'] = False
            if change == 'address':
                info['NetworkSettings']['Networks']['csle-p0-cis']['IPAddress'] = '0.0.0.0'
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.validate(info)
