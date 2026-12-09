"""Frozen guard expectations for isolated P7 setup and cleanup."""
import copy
import unittest

from scripts.p7_lab import lab_identity, cleanup_order


class LabGuardTests(unittest.TestCase):
    def setUp(self):
        self.lab = lab_identity('0123456789ab')
        self.ids = {self.lab['node']: 'a' * 64}
        self.lab.update(network_id='b' * 64, container_ids=self.ids)
        self.network = {'Name': self.lab['network'], 'Id': 'b' * 64,
                        'Labels': {'io.csle.p7.run': self.lab['run_id']},
                        'Containers': {'a' * 64: {'Name': self.lab['node']}}}

    def test_scope(self):
        for value in ('../0123456789ab', 'csle-p0-cis', '0123456789AB', ''):
            with self.subTest(value=value), self.assertRaises(ValueError):
                lab_identity(value)
        self.assertEqual(self.lab['context'], 'kind-csle-p7-0123456789ab')

    def test_exact_ids_or_absent(self):
        self.assertEqual(cleanup_order(self.lab, self.network, self.ids), ['a' * 64])
        self.network['Containers'] = {}
        self.assertEqual(cleanup_order(self.lab, self.network, {}), [])

    def test_refuse_mutated_ownership(self):
        for change in ('network', 'label', 'replacement', 'foreign', 'renamed', 'receipt'):
            net = copy.deepcopy(self.network)
            lab = copy.deepcopy(self.lab)
            actual = self.ids.copy()
            if change == 'network':
                net['Id'] = 'c' * 64
            elif change == 'label':
                net['Labels'] = {}
            elif change == 'replacement':
                actual[self.lab['node']] = 'd' * 64
            elif change == 'foreign':
                net['Containers']['e' * 64] = {'Name': 'other'}
            elif change == 'renamed':
                net['Containers']['a' * 64]['Name'] = 'renamed'
            else:
                lab['container_ids']['other'] = 'e' * 64
            with self.subTest(change=change), self.assertRaises(ValueError):
                cleanup_order(lab, net, actual)
