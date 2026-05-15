# Next-Generation Regex Engine — Idea Notes

> Captured from a research survey on next-gen regex architecture (theory, hardware
> acceleration, industry practice). Reference material for future zig-regex work.
> Not a commitment — a backlog of directions worth evaluating.

## 1. Core problem framing

- Two engine archetypes: **backtracking** (expressive: backrefs/lookaround, but
  worst-case exponential, ReDoS-prone) vs **automata-based** (bounded `O(m×n)`
  time/memory, but historically no capture/backref support).
- Goal: mathematical safety + memory bounds **without** dropping developer-facing
  expressivity. Timeouts / rate limits / atomic-group rewrites are palliative, not
  cures for the algorithmic flaw.
- DFA pitfall: fully compiled DFAs are `O(n)` but suffer **state explosion** at
  compile time. Must navigate between backtracking latency and DFA memory blowup.

## 2. Meta-Engine orchestrator (highest-priority architectural idea)

A high-level router that statically analyzes the pattern + caller's extraction
needs and dispatches to the cheapest viable engine. (Modeled on Rust
`regex-automata` and .NET `NonBacktracking`.)

Execution modules to consider:

| Module | Mechanism | Strength | Limit |
|---|---|---|---|
| Pike VM | NFA sim w/ lightweight per-state threads | `O(m×n)`, full capture offsets | slow throughput |
| Fully compiled DFA | AOT determinization | fastest search, constrained envs | state explosion, no captures |
| Hybrid (lazy) DFA | JIT DFA, cache transitions on demand | DFA-class speed, no upfront cost | cache saturation → fallback; no captures |
| Bounded backtracker | backtracking + hard visited-state cap | fast on short inputs, full captures | fails large/nested → fallback to Pike |
| One-pass DFA | specialized single-linear-pass patterns | exceptional for rigid patterns | very restrictive syntax |

Key techniques:

- **Two-phase capture extraction**: phase 1 = fast non-capturing engine (lazy DFA)
  finds global match start/end; phase 2 = capture-aware engine (Pike VM / bounded
  backtracker) runs *only* on the minimized slice. Amortizes thread-tracking cost.
- **Pay-for-play API**: `isMatch` → most aggressive DFA, skip captures entirely;
  `match`/`captures` → trigger the heavier two-phase path. Scale overhead to what
  the caller actually requested.

## 3. Pre-filtering & SIMD acceleration (bypass the automaton entirely)

- **Literal extraction**: walk AST to derive required exact/inexact substrings;
  e.g. `\w+@\w+` → `memchr` the `@`, then local reverse/forward confirm.
- **Operator expansion**: `abc?de?[x-z]ghi` → literal set `{abcde, abcdx, abcdy,
  abcdz}`. `(?i)She` → casing/canonical-equivalence variant set (incl. `ſ`).
- **Heuristic limits**: abort expansion when permutations exceed a memory budget.
- **Leftmost-first ordering**: alternation is non-commutative — `sam|samwise`
  yields only `sam` (preempts `samwise`). Preserve Perl evaluation order.
- **SIMD matchers**:
  - **Teddy** — small literal sets (≤~20), SIMD multi-char candidate finding
    (Rust regex, .NET 9).
  - **FDR** (Intel Hyperscan) — bucketed SIMD shift-or, scales 80 → tens of
    thousands of patterns in 128-bit registers.

## 4. Brzozowski derivatives (theory frontier)

- Matching as symbolic differentiation: `D_c(R)` = expression matching the suffix
  if input started with `c`. Apply recursively; match iff `E(D_x(R)) = ε`.
- Big win: **Boolean operators come for free** — intersection `&`, complement `~`,
  symmetric difference are algebraic rewrites, no automaton cross-product, no
  state explosion.
- **Lookaround support without backtracking**: treat lookarounds as generalized
  location-based anchors; advance state only if the predicate holds at the index.
  Preserves `O(m×n)`.
- Practical reference: **RE#** (.NET) — AVX-512 input-parallel prefilter, 64
  bytes/iter, BFS over derivatives merged at bit level, cached automaton
  transitions to skip ahead through multiple logical steps.

## 5. Symbolic Finite Automata + Unicode

- **SFA**: edges labeled with predicates over a Boolean algebra (e.g.
  `a ≤ x ≤ z`) instead of explicit char transitions. Avoids hundreds of thousands
  of edges for `[^\d]` over Unicode. Evaluate intersection/complement/SAT lazily
  (SMT/SAT solver, e.g. Z3-style).
- **Unicode sandwich**: treat internal text logically; normalize / expand for both
  NFC and NFD during AST lowering (macOS APFS normalization-insensitive vs POSIX
  raw UTF-8 byte compare → patterns can fail cross-platform).
- `\d` `\w` `\b` should default to **UTS#18 Level 1** semantics so multibyte /
  international scripts work without manual normalization by the user.

## 6. JIT / bytecode pipeline (for dynamic environments)

- V8 Irregexp tiered model as a template:
  - **Interpreter (Ignition)**: AST → register bytecode, fast startup, collects
    type feedback on hot paths.
  - **Baseline (Sparkplug)**: 1:1 bytecode → machine code, low latency.
  - **Optimizing (TurboFan)**: feedback-driven native code — loop unrolling, type
    specialization, dead-code elimination.
- **Macro-assembler abstraction** (V8 + WebKit YARR): emit abstract ops
  (`CheckCharacter`, `CheckNotBackReference`) → per-arch (ARM/x86) assembly.
  Keeps JIT logic hardware-agnostic.
- **Greedy-loop management**: detect possessive traits / mutually exclusive
  classes to unroll loops and discard backtracking state → flat memory profile,
  avoids `.*` stack blowup.

## 7. Hardware acceleration (ultra-high bandwidth, >100 Gbps)

- **Bit-parallel NFA**: pack transition matrix into bit masks; state step = shift
  + AND + OR. 512-bit register → up to 512 active NFA states per cycle.
- **Hybrid scalar+SIMD**: when automaton waits on a delimiter (e.g. newline),
  SIMD-scan ahead, skip irrelevant bytes, dodge DRAM cache-miss latency.
- **FPGA / MC-NFA**: NFA states as physical gates. Multi-Character NFA unrolls
  logic so FPGA ingests 4/8/16-byte strides per clock (needs phase-shift
  compensation for matches spanning block boundaries).
- **XAV / Anchor DFAs**: split regex at fixed anchor literals into chunks,
  hardware XOR pre-filter to drop non-matching payloads, cap traversal depth →
  controls state explosion (>75 Gbps in FPGA-CPU pipeline).
- **Parallelism model trade-off**:
  - *Data parallelism*: replicate engine per core, split payload — efficient but
    load-imbalance prone.
  - *Pipeline parallelism*: split engine graph across cores — low per-core memory,
    but inter-stage communication latency.

## 8. Non-regular features without losing safety

- **Backreferences** elevate to context-sensitive languages; break finite
  automata determinism (capture length unknown statically).
  - RE2 / Rust core: simply forbid them.
  - Hybrid (à la Rust **ReXile**): route regular parts to DFA/NFA, fall back to a
    **bounded backtracker** only when a backref/non-regular construct is parsed.
  - Research direction: static pre-analysis to find NFA pivot nodes for the
    backref ambiguity, allocate constrained buffers instead of unbounded
    recursion.
- **Lookaround**: best handled via Brzozowski derivatives as conditional anchors
  (see §4) — no backtracking, keeps `O(m×n)`.

## 9. Verification, fuzzing, memoization

- **Differential testing** vs PCRE is weak: dialect differences masquerade as
  bugs.
- **Grammar-aware fuzzing**: mutate per the regex AST so inputs are syntactically
  valid and actually exercise NFA/DFA logic (byte-level mutation just dies at the
  parser).
- **Metamorphic testing** via Kleene-algebra relations as dialect-independent
  oracles (e.g. if `A` matches `S`, then `A|B` must match `S`). The **ReTest**
  framework: 16 metamorphic relations, ~3× edge coverage vs traditional fuzzing.
  Especially valuable for validating SIMD bitwise transitions / FPGA unrolling.
- **Packrat parsing + PEG**: aggressive memoization → linear-time parse, guards
  the parser itself against DoS from deeply nested malicious syntax.

## 10. Distilled blueprint (priority order for this project)

1. Meta-engine orchestrator with pay-for-play API and two-phase capture (§2).
2. Vectorized literal pre-filter (Teddy-class) before automaton invocation (§3).
3. Symbolic automata + Brzozowski derivatives for Unicode scalability, Boolean
   ops, and non-backtracking lookaround (§4–5).
4. Bounded-backtracker fallback isolated for backreferences, with hard
   termination on complexity blowup (§8).
5. (Longer term) JIT bytecode tiering (§6); FPGA/bit-parallel only if a
   high-bandwidth use case appears (§7).
6. Grammar-aware + metamorphic test harness; packrat/PEG parser hardening (§9).
