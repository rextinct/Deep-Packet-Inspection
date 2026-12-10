import unittest

from dfa_engine import CompiledDFA
from signatures import DEFAULT_SIGNATURES


class CompiledDFATests(unittest.TestCase):
    def test_default_signatures_initialize_without_eager_determinization(self):
        dfa = CompiledDFA(DEFAULT_SIGNATURES)

        self.assertEqual(dfa.num_states, 1)
        self.assertEqual(dfa.transitions, [{}])
        self.assertEqual(dfa.memory_stats()["signature_count"], len(DEFAULT_SIGNATURES))

    def test_trace_matches_sql_injection_and_traversal_signatures(self):
        dfa = CompiledDFA(DEFAULT_SIGNATURES)

        _, sql_steps = dfa.trace_bytes(b"union  select")
        _, traversal_steps = dfa.trace_bytes(b"../../")

        self.assertTrue(any("SIG-SQLI-001" in step.matched_signatures for step in sql_steps))
        self.assertTrue(any("SIG-TRAV-001" in step.matched_signatures for step in traversal_steps))


if __name__ == "__main__":
    unittest.main()
