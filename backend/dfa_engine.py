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


class NFAState:
    __slots__ = ("id", "transitions", "epsilon", "accepting_sigs")

    def __init__(self, state_id: int):
        self.id: int = state_id
        self.transitions: Dict[int, Set[int]] = {}
        self.epsilon: Set[int] = set()
        self.accepting_sigs: Set[str] = set()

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
