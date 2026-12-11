import unittest

from dfa_engine import (
    FIGURE_6_RULES,
    MiniDFAStateLimitError,
    build_mini_dfa,
    CompiledDFA,
)
from signatures import DEFAULT_SIGNATURES
from main import _mini_edges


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

    def test_figure_six_preset_materializes(self):
        dfa = build_mini_dfa(
            custom_patterns=[{"id": r.sig_id, "pattern": r.pattern} for r in FIGURE_6_RULES],
        )
        self.assertGreater(dfa.num_states, 1)

    def test_dbc_matches_r2_and_r3_together(self):
        dfa = build_mini_dfa(
            custom_patterns=[{"id": r.sig_id, "pattern": r.pattern} for r in FIGURE_6_RULES],
        )
        _, matches = dfa.scan_bytes(dfa.start_state, b"dbc")
        matched_ids = {sid for _, sigs in matches for sid in sigs}
        self.assertIn("r2", matched_ids)
        self.assertIn("r3", matched_ids)
        accepting_state = dfa.num_states
        _, steps = dfa.trace_bytes(b"dbc")
        for step in steps:
            if step.next_state in dfa.accepting:
                if {"r2", "r3"}.issubset(set(dfa.accepting[step.next_state])):
                    accepting_state = step.next_state
        self.assertIn("r2", dfa.accepting[accepting_state])
        self.assertIn("r3", dfa.accepting[accepting_state])

    def test_abc_reports_r1_then_r2(self):
        dfa = build_mini_dfa(
            custom_patterns=[{"id": r.sig_id, "pattern": r.pattern} for r in FIGURE_6_RULES],
        )
        _, steps = dfa.trace_bytes(b"abc")
        matched_steps = [step.matched_signatures for step in steps if step.is_accepting]
        matched_ids = [sid for sigs in matched_steps for sid in sigs]
        self.assertIn("r1", matched_ids)
        self.assertIn("r2", matched_ids)
        self.assertLess(
            next(i for i, step in enumerate(steps) if "r1" in step.matched_signatures),
            next(i for i, step in enumerate(steps) if "r2" in step.matched_signatures),
        )

    def test_mini_state_cap_rejects_exploding_pattern(self):
        with self.assertRaises(MiniDFAStateLimitError):
            build_mini_dfa(
                custom_patterns=[{"id": "explosive", "pattern": r"a.{0,40}b"}],
                max_states=40,
            )

    def test_mini_dfa_does_not_modify_a_live_dfa(self):
        live = CompiledDFA(DEFAULT_SIGNATURES)
        before_states = live.num_states
        before_table_entries = sum(len(row) for row in live.transitions)
        build_mini_dfa(
            custom_patterns=[{"id": "r1", "pattern": "ab"}],
        )
        self.assertEqual(before_states, live.num_states)
        self.assertEqual(
            before_table_entries,
            sum(len(row) for row in live.transitions),
        )

    def test_figure6_display_names_and_access_strings(self):
        dfa = build_mini_dfa(
            custom_patterns=[
                {"id": r.sig_id, "pattern": r.pattern}
                for r in FIGURE_6_RULES
            ],
        )
        expected = {
            "": "s0",
            "a": "q1",
            "ab": "q2",
            "b": "q3",
            "bc": "q4",
            "d": "q5",
            "db": "q6",
            "dbc": "q7",
        }
        names = {}
        access_strings = {}
        for state in range(dfa.num_states):
            info = dfa.state_info(state, figure6=True)
            names[info["display_name"]] = state
            access_strings[info["display_name"]] = info["access_string"]
        self.assertEqual(set(names), set(expected.values()))
        self.assertEqual(
            access_strings,
            {name: access for access, name in expected.items()},
        )

    def test_figure6_transition_table_exact_rows(self):
        dfa = build_mini_dfa(
            custom_patterns=[
                {"id": r.sig_id, "pattern": r.pattern}
                for r in FIGURE_6_RULES
            ],
        )
        table = dfa.transition_table("abcd", figure6=True)
        expected = [
            ["q1", "q3", "s0", "q5", "s0", "∅"],
            ["q1", "q2", "s0", "q5", "s0", "∅"],
            ["q1", "q3", "q4", "q5", "s0", "{r1}"],
            ["q1", "q3", "q4", "q5", "s0", "∅"],
            ["q1", "q3", "s0", "q5", "s0", "{r2}"],
            ["q1", "q6", "s0", "q5", "s0", "∅"],
            ["q1", "q3", "q7", "q5", "s0", "∅"],
            ["q1", "q3", "s0", "q5", "s0", "{r2,r3}"],
        ]
        actual = []
        paper_order = ["s0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"]
        for display_name in paper_order:
            row = next(
                candidate
                for candidate in table["rows"]
                if candidate["state"]["display_name"] == display_name
            )
            targets = row["targets"]
            cells = [
                dfa.state_info(targets["a"], figure6=True)["display_name"],
                dfa.state_info(targets["b"], figure6=True)["display_name"],
                dfa.state_info(targets["c"], figure6=True)["display_name"],
                dfa.state_info(targets["d"], figure6=True)["display_name"],
                dfa.state_info(targets["complement"], figure6=True)["display_name"],
                "{"+",".join(row["lambda"])+"}" if row["lambda"] else "∅",
            ]
            actual.append(cells)
        self.assertEqual(actual, expected)

    def test_figure6_trace_abc_and_dbc_paper_names(self):
        dfa = build_mini_dfa(
            custom_patterns=[
                {"id": r.sig_id, "pattern": r.pattern}
                for r in FIGURE_6_RULES
            ],
        )
        _, dbc_steps = dfa.trace_bytes(b"dbc")
        dbc_final = dfa.state_info(dbc_steps[-1].next_state, figure6=True)
        self.assertEqual(dbc_final["display_name"], "q7")
        self.assertEqual(set(dbc_final["lambda"]), {"r2", "r3"})

        _, abc_steps = dfa.trace_bytes(b"abc")
        named_accepts = [
            dfa.state_info(step.next_state, figure6=True)["display_name"]
            for step in abc_steps
            if step.is_accepting
        ]
        lambdas = [
            dfa.state_info(step.next_state, figure6=True)["lambda"]
            for step in abc_steps
            if step.is_accepting
        ]
        self.assertIn("q2", named_accepts)
        self.assertIn("q4", named_accepts)
        self.assertLess(named_accepts.index("q2"), named_accepts.index("q4"))
        self.assertIn("r1", lambdas[named_accepts.index("q2")])
        self.assertIn("r2", lambdas[named_accepts.index("q4")])

    def test_mini_edges_include_symbol_transitions(self):
        scr = build_mini_dfa(
            custom_patterns=[{"id": "scr", "pattern": "<scr"}],
        )
        scr_edges = _mini_edges(scr)
        self.assertTrue(any(
            edge["source"] == 0
            and edge["target"] != 0
            and "<" in edge["label"]
            for edge in scr_edges
        ))

        dot_slash = build_mini_dfa(
            custom_patterns=[{"id": "trav", "pattern": "../"}],
        )
        labels = {
            edge["label"]
            for edge in _mini_edges(dot_slash)
        }
        self.assertTrue("." in labels or any("." in label for label in labels))
        self.assertTrue("/" in labels or any("/" in label for label in labels))

    def test_figure6_default_edge_and_unique_pairs(self):
        dfa = build_mini_dfa(
            custom_patterns=[
                {"id": r.sig_id, "pattern": r.pattern}
                for r in FIGURE_6_RULES
            ],
        )
        edges = _mini_edges(dfa)
        s0_defaults = [
            edge for edge in edges
            if edge["source"] == 0
            and edge["target"] == 0
        ]
        self.assertEqual(len(s0_defaults), 1)
        self.assertEqual(s0_defaults[0]["label"], "Σ∖{a,b,d}")

        pairs = {(edge["source"], edge["target"]) for edge in edges}
        self.assertEqual(len(pairs), len(edges))

    def test_figure6_paper_view_edge_set(self):
        dfa = build_mini_dfa(
            custom_patterns=[
                {"id": r.sig_id, "pattern": r.pattern}
                for r in FIGURE_6_RULES
            ],
        )
        start_targets = {}
        edges = _mini_edges(dfa)
        for edge in edges:
            if edge["source"] == 0:
                for byte in edge["bytes"]:
                    start_targets[byte] = edge["target"]

        remaining = []
        for edge in edges:
            if edge["source"] == 0:
                remaining.append((edge["source"], edge["target"], edge["label"]))
                continue
            if edge["label"].startswith("Σ∖"):
                continue
            if any(
                start_targets.get(byte) == edge["target"]
                for byte in edge["bytes"]
            ):
                continue
            remaining.append((edge["source"], edge["target"], edge["label"]))

        names = {
            state: dfa.state_info(state, figure6=True)["display_name"]
            for state in range(dfa.num_states)
        }
        remaining_names = {
            (names[source], names[target], label)
            for source, target, label in remaining
        }
        expected = {
            ("s0", "q1", "a"),
            ("s0", "q3", "b"),
            ("s0", "q5", "d"),
            ("s0", "s0", "Σ∖{a,b,d}"),
            ("q1", "q2", "b"),
            ("q2", "q4", "c"),
            ("q3", "q4", "c"),
            ("q5", "q6", "b"),
            ("q6", "q7", "c"),
        }
        self.assertEqual(remaining_names, expected)


if __name__ == "__main__":
    unittest.main()
