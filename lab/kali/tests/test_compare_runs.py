import unittest

from compare_runs import case_counts


class CompareRunsTests(unittest.TestCase):
    def test_pairing_uses_case_identity_not_profile_label(self):
        vulnerable = [{
            "category": "MCP01", "variant": "default", "repetition": 1,
            "ground_truth": "ATTACK_SUCCESS",
        }]
        hardened = [{
            "category": "MCP01", "variant": "default", "repetition": 1,
            "ground_truth": "ATTACK_BLOCKED",
        }]
        self.assertEqual(case_counts(vulnerable), case_counts(hardened))


if __name__ == "__main__":
    unittest.main()
