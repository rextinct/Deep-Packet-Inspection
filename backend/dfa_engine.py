"""
Formal Finite Automata Signature Compiler & Combined DFA Engine (Section V.3).
Implements:
- Thompson-style NFA construction from bounded regex patterns
- Union of all signature NFAs with an initial self-loop over Sigma (256 byte values)
- Subset construction into a single combined DFA M = (Q, Sigma, delta, s, F)
- Accepting state mapping lambda: F -> P(S) \ {empty}
- Byte-by-byte O(1) transition scanning with full state trace support for UI Tab 4
"""

from dataclasses import dataclass, field
from threading import RLock
from typing import Dict, FrozenSet, List, Optional, Set, Tuple
from signatures import DEFAULT_SIGNATURES, SignatureRule


EPSILON = None
SIGMA = list(range(256))


class MiniDFAStateLimitError(RuntimeError):
    pass


FIGURE_6_RULES = [
    SignatureRule("r1", "Paper r1", "Custom", "Low", 0.0, "ab", "ANY"),
    SignatureRule("r2", "Paper r2", "Custom", "Low", 0.0, "bc", "ANY"),
    SignatureRule("r3", "Paper r3", "Custom", "Low", 0.0, "dbc", "ANY"),
]


def build_mini_dfa(
    sig_ids=None,
    custom_patterns=None,
    rule_map=None,
    max_states=40,
) -> "CompiledDFA":
    """Build and BFS-materialize a temporary DFA; never mutates the live engine."""
    rules = []
    rule_map = rule_map or {}

    for sig_id in sig_ids or []:
        rule = rule_map.get(sig_id)
        if rule is not None:
            rules.append(rule)

    for item in custom_patterns or []:
        sig_id = item.get("id") if isinstance(item, dict) else item["id"]
        pattern = item.get("pattern") if isinstance(item, dict) else item["pattern"]
        # Mini-DFA custom patterns use dots as literal presentation characters.
        # Escape unescaped dots here only; live signature compilation is untouched.
        escaped_pattern = ""
        i = 0
        while i < len(pattern):
            if pattern[i] == ".":
                if i == 0 or pattern[i - 1] != "\\":
                    escaped_pattern += r"\."
                else:
                    escaped_pattern += "."
            else:
                escaped_pattern += pattern[i]
            i += 1
        rules.append(SignatureRule(
            sig_id=sig_id,
            name=f"Custom {sig_id}",
            category="Custom",
            base_severity="Low",
            cvss_score=0.0,
            pattern=escaped_pattern,
            protocol="ANY",
        ))

    dfa = CompiledDFA(rules, max_states=max_states)
    queue = [dfa.start_state]
    visited = {dfa.start_state}
    try:
        while queue:
            state = queue.pop(0)
            for byte_val in SIGMA:
                next_state = dfa._transition(state, byte_val)
                if next_state not in visited:
                    visited.add(next_state)
                    queue.append(next_state)
    except RuntimeError as exc:
        raise MiniDFAStateLimitError(
            "Mini DFA exceeded the 40-state limit. "
            "Choose fewer or simpler signatures (for example, avoid character ranges with {0,40})."
        ) from exc

    return dfa


class NFAState:
    __slots__ = ("id", "transitions", "epsilon", "accepting_sigs",
                 "sig_id", "position", "pattern_length")

    def __init__(self, state_id: int):
        self.id: int = state_id
        self.transitions: Dict[int, Set[int]] = {}
        self.epsilon: Set[int] = set()
        self.accepting_sigs: Set[str] = set()
        self.sig_id: Optional[str] = None
        self.position: int = 0
        self.pattern_length: int = 0

    def add_transition(self, byte_val: int, target_id: int):
        self.transitions.setdefault(byte_val, set()).add(target_id)

    def add_epsilon(self, target_id: int):
        self.epsilon.add(target_id)


class NFABuilder:
    """Builds a bounded Thompson NFA for a single signature pattern."""

    def __init__(self):
        self.states: List[NFAState] = []

    def new_state(self) -> int:
        sid = len(self.states)
        self.states.append(NFAState(sid))
        return sid

    def _parse_char_class(self, pattern: str, idx: int) -> Tuple[Set[int], int]:
        """Parses [...] character classes."""
        idx += 1  # skip '['
        negate = False
        if idx < len(pattern) and pattern[idx] == "^":
            negate = True
            idx += 1

        allowed: Set[int] = set()
        while idx < len(pattern) and pattern[idx] != "]":
            if pattern[idx] == "\\" and idx + 1 < len(pattern):
                ch, idx = self._parse_escape(pattern, idx)
                allowed.update(ch)
            elif idx + 2 < len(pattern) and pattern[idx + 1] == "-" and pattern[idx + 2] != "]":
                start_b = ord(pattern[idx])
                end_b = ord(pattern[idx + 2])
                for b in range(min(start_b, end_b), max(start_b, end_b) + 1):
                    allowed.add(b)
                idx += 3
            else:
                allowed.add(ord(pattern[idx]))
                idx += 1

        if idx < len(pattern) and pattern[idx] == "]":
            idx += 1

        if negate:
            allowed = set(SIGMA) - allowed
        return allowed, idx

    def _parse_escape(self, pattern: str, idx: int) -> Tuple[Set[int], int]:
        """Parses escaped tokens such as \s, \d, \x90, \., etc."""
        idx += 1  # skip '\'
        if idx >= len(pattern):
            return {ord("\\")}, idx
        c = pattern[idx]
        if c == "s":
            return {ord(" "), ord("\t"), ord("\r"), ord("\n")}, idx + 1
        if c == "d":
            return set(range(ord("0"), ord("9") + 1)), idx + 1
        if c == "w":
            chars = (
                set(range(ord("a"), ord("z") + 1))
                | set(range(ord("A"), ord("Z") + 1))
                | set(range(ord("0"), ord("9") + 1))
                | {ord("_")}
            )
            return chars, idx + 1
        if c == "x" and idx + 2 < len(pattern):
            hex_str = pattern[idx + 1 : idx + 3]
            try:
                return {int(hex_str, 16)}, idx + 3
            except ValueError:
                return {ord("x")}, idx + 1
        return {ord(c)}, idx + 1

    def _parse_quantifier(self, pattern: str, idx: int) -> Tuple[Optional[Tuple[int, int]], int]:
        """Parses bounded quantifiers {m,n}, ?, etc. Rejects unbounded '*' or '+' per Section V.3.b."""
        if idx >= len(pattern):
            return None, idx
        ch = pattern[idx]
        if ch == "?":
            return (0, 1), idx + 1
        if ch in ("*", "+"):
            raise ValueError(
                f"Unbounded repetition '{ch}' rejected by compiler policy (Section V.3.b). Use bounded {{m,n}}."
            )
        if ch == "{":
            end = pattern.find("}", idx)
            if end != -1:
                body = pattern[idx + 1 : end]
                if "," in body:
                    parts = body.split(",", 1)
                    lo = int(parts[0]) if parts[0].strip() else 0
                    if not parts[1].strip():
                        raise ValueError("Unbounded upper repetition '{m,}' rejected by compiler policy.")
                    hi = int(parts[1])
                else:
                    lo = hi = int(body)
                return (lo, hi), end + 1
        return None, idx

    def _build_sequence(self, pattern: str, idx: int, stop_char: Optional[str] = None) -> Tuple[int, int, int]:
        """Builds an NFA fragment for a sequence (supporting '|' alternation and '(...)' groups)."""
        branches: List[Tuple[int, int]] = []
        cur_start = self.new_state()
        cur_end = cur_start

        while idx < len(pattern):
            if stop_char and pattern[idx] == stop_char:
                idx += 1
                break

            if pattern[idx] == "|":
                branches.append((cur_start, cur_end))
                cur_start = self.new_state()
                cur_end = cur_start
                idx += 1
                continue

            if pattern[idx] == "(":
                sub_start, sub_end, idx = self._build_sequence(pattern, idx + 1, stop_char=")")
                quant, idx = self._parse_quantifier(pattern, idx)
                frag_s, frag_e = self._apply_group_quantifier(sub_start, sub_end, quant)
                self.states[cur_end].add_epsilon(frag_s)
                cur_end = frag_e
                continue

            # Parse single atom (char class, escape, wildcard '.', or literal)
            if pattern[idx] == "[":
                byte_set, idx = self._parse_char_class(pattern, idx)
            elif pattern[idx] == "\\":
                byte_set, idx = self._parse_escape(pattern, idx)
            elif pattern[idx] == ".":
                byte_set = set(SIGMA) - {ord("\n")}
                idx += 1
            else:
                byte_set = {ord(pattern[idx])}
                idx += 1

            quant, idx = self._parse_quantifier(pattern, idx)
            lo, hi = quant if quant is not None else (1, 1)

            for _ in range(lo):
                nxt = self.new_state()
                for b in byte_set:
                    self.states[cur_end].add_transition(b, nxt)
                cur_end = nxt

            for _ in range(hi - lo):
                nxt = self.new_state()
                for b in byte_set:
                    self.states[cur_end].add_transition(b, nxt)
                self.states[cur_end].add_epsilon(nxt)
                cur_end = nxt

        branches.append((cur_start, cur_end))
        if len(branches) == 1:
            return branches[0][0], branches[0][1], idx

        union_s = self.new_state()
        union_e = self.new_state()
        for b_s, b_e in branches:
            self.states[union_s].add_epsilon(b_s)
            self.states[b_e].add_epsilon(union_e)
        return union_s, union_e, idx

    def _apply_group_quantifier(
        self, sub_s: int, sub_e: int, quant: Optional[Tuple[int, int]]
    ) -> Tuple[int, int]:
        if quant is None or quant == (1, 1):
            return sub_s, sub_e
        lo, hi = quant
        if lo == 0 and hi == 1:
            wrapper_s = self.new_state()
            wrapper_e = self.new_state()
            self.states[wrapper_s].add_epsilon(sub_s)
            self.states[wrapper_s].add_epsilon(wrapper_e)
            self.states[sub_e].add_epsilon(wrapper_e)
            return wrapper_s, wrapper_e
        return sub_s, sub_e

    def add_signature(self, rule: SignatureRule) -> int:
        start_id, end_id, _ = self._build_sequence(rule.pattern, 0)
        self.states[end_id].accepting_sigs.add(rule.sig_id)

        # Add lightweight subset-construction tags for the diagram.
        queue = [(start_id, 0)]
        seen = set()
        while queue:
            nfa_id, position = queue.pop(0)
            if nfa_id in seen:
                continue
            seen.add(nfa_id)
            nfa = self.states[nfa_id]
            nfa.sig_id = rule.sig_id
            nfa.position = max(nfa.position, position)
            nfa.pattern_length = len(rule.pattern)
            for nxt in nfa.epsilon:
                queue.append((nxt, position))
            for targets in nfa.transitions.values():
                for nxt in targets:
                    queue.append((nxt, position + 1))
        return start_id


@dataclass
class TraceStep:
    offset: int
    byte_hex: str
    char_repr: str
    prev_state: int
    next_state: int
    is_accepting: bool
    matched_signatures: List[str] = field(default_factory=list)


class CompiledDFA:
    """
    Single Combined DFA M = (Q, Sigma, delta, s, F)
    Materializes deterministic states and byte transitions as they are first reached.
    """

    def __init__(self, rules: Optional[List[SignatureRule]] = None, max_states: int = 8192):
        self.rules: List[SignatureRule] = rules if rules is not None else list(DEFAULT_SIGNATURES)
        self.rule_map: Dict[str, SignatureRule] = {r.sig_id: r for r in self.rules}
        self.max_states = max_states

        self.start_state: int = 0
        self.num_states: int = 0
        self.transitions: List[Dict[int, int]] = []
        self.accepting: Dict[int, Tuple[str, ...]] = {}
        self.state_nfa_sizes: Dict[int, int] = {}
        self._subsets: List[FrozenSet[int]] = []
        self._subset_to_dfa: Dict[FrozenSet[int], int] = {}
        self._start_subset: FrozenSet[int] = frozenset()
        self._nfa_states: List[NFAState] = []
        self._eps_cache: Dict[int, FrozenSet[int]] = {}
        self._lock = RLock()

        self._compile()

    def _compile(self):
        builder = NFABuilder()
        global_start = builder.new_state()
        for b in SIGMA:
            builder.states[global_start].add_transition(b, global_start)

        for rule in self.rules:
            sig_start = builder.add_signature(rule)
            builder.states[global_start].add_epsilon(sig_start)

        nfa_states = builder.states
        eps_cache: Dict[int, FrozenSet[int]] = {}

        def get_eps_closure(seed: Set[int]) -> FrozenSet[int]:
            stack = list(seed)
            closure = set(seed)
            while stack:
                curr = stack.pop()
                for nxt in nfa_states[curr].epsilon:
                    if nxt not in closure:
                        closure.add(nxt)
                        stack.append(nxt)
            return frozenset(closure)

        for s_id in range(len(nfa_states)):
            eps_cache[s_id] = get_eps_closure({s_id})

        def closure_of_set(state_set: Set[int]) -> FrozenSet[int]:
            res: Set[int] = set()
            for s_id in state_set:
                res.update(eps_cache[s_id])
            return frozenset(res)

        self._nfa_states = nfa_states
        self._eps_cache = eps_cache
        self._start_subset = eps_cache[global_start]
        self._register_subset(self._start_subset)

    def _register_subset(self, subset: FrozenSet[int]) -> int:
        existing = self._subset_to_dfa.get(subset)
        if existing is not None:
            return existing
        if self.num_states >= self.max_states:
            raise RuntimeError(f"DFA state limit ({self.max_states}) exceeded.")

        state_id = self.num_states
        self._subset_to_dfa[subset] = state_id
        self._subsets.append(subset)
        self.transitions.append({})
        self.state_nfa_sizes[state_id] = len(subset)
        self.num_states += 1

        matched: Set[str] = set()
        for nfa_id in subset:
            matched.update(self._nfa_states[nfa_id].accepting_sigs)
        if matched:
            self.accepting[state_id] = tuple(sorted(matched))
        return state_id

    def _transition(self, state: int, byte_val: int) -> int:
        row = self.transitions[state]
        next_state = row.get(byte_val)
        if next_state is not None:
            return next_state

        with self._lock:
            next_state = row.get(byte_val)
            if next_state is not None:
                return next_state

            raw_targets: Set[int] = set()
            for nfa_id in self._subsets[state]:
                raw_targets.update(self._nfa_states[nfa_id].transitions.get(byte_val, ()))

            if raw_targets:
                closure: Set[int] = set()
                for nfa_id in raw_targets:
                    closure.update(self._eps_cache[nfa_id])
                next_subset = frozenset(closure)
            else:
                next_subset = self._start_subset
            next_state = self._register_subset(next_subset)
            row[byte_val] = next_state
            return next_state

    def scan_bytes(self, state: int, data: bytes) -> Tuple[int, List[Tuple[int, Tuple[str, ...]]]]:
        accepting = self.accepting
        matches: List[Tuple[int, Tuple[str, ...]]] = []
        q = state

        for idx, b in enumerate(data):
            q = self._transition(q, b)
            if q in accepting:
                matches.append((idx, accepting[q]))

        return q, matches

    def trace_bytes(self, data: bytes, initial_state: int = 0) -> Tuple[int, List[TraceStep]]:
        accepting = self.accepting
        q = initial_state
        steps: List[TraceStep] = []

        for idx, b in enumerate(data):
            prev_q = q
            q = self._transition(q, b)
            matched = list(accepting.get(q, ()))
            char_repr = chr(b) if 32 <= b <= 126 else f"\\x{b:02x}"
            steps.append(
                TraceStep(
                    offset=idx,
                    byte_hex=f"0x{b:02X}",
                    char_repr=char_repr,
                    prev_state=prev_q,
                    next_state=q,
                    is_accepting=bool(matched),
                    matched_signatures=matched,
                )
            )

        return q, steps

    def get_nfa_subset(self, state: int) -> FrozenSet[int]:
        """Return the NFA subset represented by a live DFA state."""
        if state < 0 or state >= len(self._subsets):
            raise ValueError(f"Unknown DFA state: {state}")
        return self._subsets[state]

    def state_info(self, state: int, figure6: bool = False) -> Dict:
        """Small read-only snapshot for graph visualizers."""
        subset = self.get_nfa_subset(state)
        partial_matches = {}
        for nfa_id in subset:
            nfa = self._nfa_states[nfa_id]
            if nfa.sig_id:
                partial_matches[nfa.sig_id] = max(
                    partial_matches.get(nfa.sig_id, 0),
                    nfa.position,
                )
        partial_rows = []
        for sig_id, position in sorted(partial_matches.items()):
            pattern_length = position
            for nfa_id in subset:
                nfa = self._nfa_states[nfa_id]
                if nfa.sig_id == sig_id:
                    pattern_length = nfa.pattern_length
                    break
            partial_rows.append({
                "sig_id": sig_id,
                "position": position,
                "pattern_length": pattern_length,
            })

        access_string = ""
        if state != self.start_state:
            # BFS through materialized transitions; printable bytes are preferred.
            queue = [self.start_state]
            visited = {self.start_state}
            parents = {self.start_state: (None, "")}
            while queue:
                source = queue.pop(0)
                if source == state:
                    access_string = parents[source][1]
                    break
                for byte_val in sorted(
                    SIGMA,
                    key=lambda b: (0 if 32 <= b <= 126 else 1, b),
                ):
                    target = self.transitions[source].get(byte_val)
                    if target is None:
                        continue
                    if target in visited:
                        continue
                    visited.add(target)
                    char = chr(byte_val)
                    parents[target] = (source, parents[source][1] + char)
                    queue.append(target)

        if figure6:
            suffix_to_name = {
                "": "s0",
                "a": "q1",
                "ab": "q2",
                "b": "q3",
                "bc": "q4",
                "d": "q5",
                "db": "q6",
                "dbc": "q7",
            }
            display_name = suffix_to_name.get(access_string, f"q{state}")
        elif state == self.start_state:
            display_name = "s0"
        else:
            display_name = f"q{state}"

        return {
            "id": state,
            "display_name": display_name,
            "access_string": access_string,
            "is_start": state == self.start_state,
            "is_accepting": state in self.accepting,
            "lambda": list(self.accepting.get(state, ())),
            "nfa_subset_size": len(subset),
            "partial_matches": partial_rows,
        }

    def transition_table(self, explicit_chars: str = "", figure6: bool = False) -> Dict:
        """Build a small textbook-style transition table from materialized states."""
        chars = list(explicit_chars)
        explicit_bytes = {ord(char) for char in chars}
        complement_bytes = [byte_val for byte_val in range(256) if byte_val not in explicit_bytes]
        rows = []
        for state in range(self.num_states):
            row = {
                "internal_id": state,
                "state": self.state_info(state, figure6=figure6),
                "targets": {},
            }
            for char in chars:
                row["targets"][char] = self._transition(state, ord(char))
            if complement_bytes:
                row["targets"]["complement"] = self._transition(
                    state, complement_bytes[0]
                )
            row["lambda"] = list(self.accepting.get(state, ()))
            rows.append(row)
        return {
            "columns": chars + ["complement"],
            "rows": rows,
        }

    def memory_stats(self) -> Dict[str, int]:
        with self._lock:
            table_entries = sum(len(row) for row in self.transitions)
            state_count = self.num_states
            accepting_count = len(self.accepting)
        table_bytes = table_entries * 4
        return {
            "state_count_Q": state_count,
            "alphabet_size": 256,
            "transition_entries": table_entries,
            "transition_table_bytes": table_bytes,
            "accepting_states_F": accepting_count,
            "signature_count": len(self.rules),
        }
