# Research: rules compiled to "bytecode" on the control plane

Done 2026-12-01 against `main` @ `90cbc81`, CRS `v4.30.0` (`envoy-coraza/crs`), `regex 1.13.2`, `regex-automata 0.4.19`, Rust 1.99.1, node v22.23.1 (V8) for the Wasm runs. Host: 16 CPUs, load average about 40 from unrelated jobs for most of the session.

**Summary:** Shipping `@rx` as automata compiled ahead of time is possible and was prototyped end to end, with identical verdicts, natively and in Wasm. It does not make filtering meaningfully faster: non-matching regex calls are about 15% of a CRS request's instructions, and the precompiled automata recovered 1 to 3% natively and about 5% in Wasm. It shortens cold load by 10 to 33% at a cost of 7 to 51 MiB of artifact per policy. The engine follows the Go Coraza execution model, not ModSecurity's PCRE2-based one, and the prototype stays inside that model (see "Which execution model this is").

## Question

Could the control plane compile rules to a bytecode that the engine only loads, so that traffic filtering is faster than "regex parsing"?

## What the engine does today (read from source)

- Only `@rx` uses a regex. CRS 4.30 yields 320 `@rx` operator instances (297 unique) out of 693 `SecRule` lines; 10 take the byte path, 16 are negated.
- Each pattern is compiled once, at rule load, by `CompiledRx::new` (`coraza/src/operators/pattern.rs:55`). Nothing is parsed per request.
- `SecRxPreFilter` is accepted and ignored (`coraza/src/seclang/parser.rs:1657`); Go Coraza implements it in `internal/operators/rx.go`.

## What can be serialized (read from the pinned `regex-automata` source)

- Dense and sparse DFAs: `to_bytes_little_endian`, `from_bytes` (validating), `from_bytes_unchecked` (`unsafe`, constant time). Bytes are guaranteed readable by semver-compatible releases of the crate; endianness must match.
- A DFA answers match or no match only. Capture groups still need the regex.
- The `regex` crate's own compiled form (meta engine, NFA, lazy DFA) has no serialization.
- DFA construction is worst-case exponential in pattern size.

## Which execution model this is (added 2026-12-09)

**Summary:** coraza-rs follows the Go Coraza model, and the prototype stays inside it. Neither ModSecurity nor Go Coraza runs rules on a bytecode VM. The VM-like part of ModSecurity is its regex engine, PCRE2, which compiles each pattern to bytecode and then to native code with a JIT. For this project the Go Coraza model is the better fit, for the five reasons below; it is not better on every axis.

Read from source: ModSecurity `v3/master` @ `61a7d1c` and `v2/master` @ `03bbda9` (GitHub, 2026-12-09), Go Coraza @ `d9cc9bef` (`../coraza`), coraza-rs @ `90cbc81`. No ModSecurity build or benchmark was run.

### The four engines side by side

| Engine | Rules at load | Rules per request | Regex at load | Regex per request |
| --- | --- | --- | --- | --- |
| ModSecurity v3 | Bison parser builds C++ rule objects | `RulesSet::evaluate` loops a per-phase vector and calls `rule->evaluate` | `pcre2_compile` to PCRE2 bytecode, then `pcre2_jit_compile` to native code (`src/utils/regex.cc`) | `pcre2_jit_match`, falling back to the `pcre2_match` interpreter; backtracking |
| ModSecurity v2 | Array of `msre_rule` | `msre_ruleset_process_phase` loops and calls `msre_rule_process` (`apache2/re.c`) | `pcre2_compile` plus `pcre2_jit_compile` (`apache2/msc_pcre.c`) | Backtracking, with a match limit from configuration or a build-time default |
| Go Coraza | SecLang parser builds rule structs | `RuleGroup.Eval` loops `rg.rules` | `regexp.Compile`, memoized by pattern (`internal/operators/rx.go`) | Automaton simulation, linear time |
| coraza-rs | SecLang parser builds `Rule` values | `Transaction::run_phase` loops the rules | `regex::Regex::new` (`pattern.rs:55`) | Lazy DFA with literal prefilters, linear time |

So all four walk an in-memory list of compiled rule objects. They differ in the regex engine, and that is where "VM" applies:

- **ModSecurity model:** a backtracking regex VM. PCRE2 bytecode is interpreted or JIT-compiled, and it supports look-around and backreferences. ModSecurity v3 also keeps real VM bytecode for Lua rule scripts (`lua_dump` at load, `lua_load` per run in `src/engine/lua.cc`), but only for `SecRuleScript`.
- **Go Coraza model:** an automaton regex engine. Go's `regexp` documents RE2 syntax and time linear in the input; Rust's `regex` documents worst case `O(m * n)` and no look-around or backreferences (`regex-1.13.2/src/lib.rs:5-7`).

The prototype is the Go Coraza model with one step changed: the match/no-match automaton is built ahead of time and shipped, instead of built lazily in the data plane. It does not add a rule VM.

### Why the Go Coraza model is the better fit here

1. **Bounded work on hostile input.** An automaton engine cannot be driven into exponential backtracking. PCRE2 needs a match limit to bound it. In ModSecurity v3 the limit applies only when `SecPcreMatchLimit` is set, and a search that hits it is "neither a match nor a mismatch", so the rule does not fire (`src/operators/rx.cc`). coraza-rs needs no such limit and has no `MSC_PCRE_LIMITS_EXCEEDED` path to get wrong.
2. **CRS loses nothing.** All 320 CRS 4.30 `@rx` patterns compiled with the `regex` crate in the census, so the rule set does not use the features only a backtracking engine has.
3. **Parity with the reference.** coraza-rs is checked against Go Coraza. Using the same engine family keeps `@rx` verdicts close by construction. Differences between the two, such as Go's ASCII-only `\w`, `\d`, `\s` and `\b`, are bridged by a pattern rewrite (`ascii_perl_classes` in `pattern.rs`).
4. **The JIT half of the ModSecurity model is unavailable in Wasm.** A JIT emits native machine code at run time, which a Wasm module cannot do. Inside the Envoy filter, PCRE2 would run on its interpreter only. This was not measured.
5. **Rule dispatch is not where the time goes.** In the benign PL1 profile, `Transaction::run_phase` is 0.73% and `OperatorEnum::evaluate_outcome` is 0.67% of instructions. A rule-level bytecode VM would replace that 1 to 2%, and precompiled regex automata recovered 1 to 5% (results below).

### Where the ModSecurity model is better

- **Expressiveness.** A custom rule that uses look-around or a backreference loads in ModSecurity and fails to load here.
- **Raw match speed with JIT, natively.** PCRE2 with JIT may well be faster per match than a lazy DFA on some patterns. This was not measured, so the claim in point 5 is about this engine's profile only.
- **A native serialized form exists.** PCRE2 has `pcre2_serialize_encode` and `pcre2_serialize_decode`. Its man page calls the result "really just a bytecode dump", says JIT data cannot be saved, and requires the same PCRE2 version, code unit width, endianness and pointer width on reload. ModSecurity v3's `regex.cc` does not use it.

That last point also separates the two "ship a compiled matcher" options. PCRE2 bytecode built on a 64-bit control plane cannot be reloaded in a 32-bit Wasm data plane, because the pointer width differs. The dense DFAs built here on x86-64 loaded unchanged in `wasm32` with identical verdicts.

## Method

`Parser::register_operator("rx", ...)` overrides the built-in operator, so the prototype lives entirely in `exp/` and the repository was not changed.

- `census`: collect every `@rx` argument as the SecLang compiler passes it, apply the same rewrite as `CompiledRx::new` (copied from `pattern.rs`), build one unminimized dense DFA per unique pattern with a 64 MiB limit.
- `one` / `load`: one configuration per process under `perf stat -e instructions:u`, pinned to one CPU. Per-request cost is (n requests minus 0 requests) / n.
- Configurations: built-in `@rx`; wrapper using `regex`; wrapper using the precompiled DFA for match/no-match, with `regex` for captures on a hit and for patterns with no DFA; a ceiling where every non-matching `@rx` call returns at once.
- Requests: the benign 10-argument POST from `coraza/benches/micro.rs`, the same plus a 2 KiB prose argument, the same plus four attack arguments. Phases 1 and 2.
- Verdict check before timing: matched rule ids and interruption equal the built-in in every mode; 0 DFA/regex disagreements across all calls.
- Wasm: the same binary built for `wasm32-wasip1`, run by `exp/run-wasi.mjs`. The DFAs were built on x86-64 and loaded unchanged.

Wall-clock numbers were not usable on the loaded host, so results are instruction counts.

## Results

### Feasibility and size (`census.out`, `census.tsv`)

| Budget per pattern | Instances covered (of 320) | Dense DFA bytes |
| --- | --- | --- |
| 256 KiB | 236 | 7.2 MiB |
| 1 MiB | 257 | 18.9 MiB |
| 4 MiB | 272 | 50.9 MiB |

- 23 of 287 unique text patterns did not build within 64 MiB each. The 264 that built total 237 MiB dense, 98 MiB sparse.
- Building them took 57.6 CPU-seconds.
- Heap held by the whole built-in WAF today: 29.9 MiB.

### Per request, instructions (`perfstat.tsv`, `perfstat-wasm-v8.tsv`), DFA budget 1 MiB

| Run | Built-in | Wrapper + regex | Wrapper + DFA | Ceiling |
| --- | --- | --- | --- | --- |
| Native PL1 benign | 10.68 M | 10.57 M | 10.28 M (-2.7%) | 8.98 M (-15.0%) |
| Native PL1 + 2 KiB | 18.64 M | 18.50 M | 18.27 M (-1.3%) | 15.79 M (-14.7%) |
| Native PL1 attack | 12.99 M | 12.85 M | 12.48 M (-2.9%) | 10.98 M (-14.6%) |
| Native PL4 benign | 17.60 M | 17.37 M | 16.81 M (-3.3%) | 14.31 M (-17.6%) |
| Native PL4 + 2 KiB | 30.98 M | 30.76 M | 30.42 M (-1.1%) | 25.58 M (-16.8%) |
| Native PL4 attack | 22.18 M | 21.94 M | 21.23 M (-3.2%) | 18.66 M (-15.0%) |
| Wasm PL1 benign | 25.48 M | 25.25 M | 24.09 M (-4.6%) | 21.56 M (-14.6%) |
| Wasm PL1 + 2 KiB | 41.68 M | 41.35 M | 39.08 M (-5.5%) | 34.05 M (-17.7%) |
| Wasm PL1 attack | 29.95 M | 29.81 M | 28.27 M (-5.2%) | 25.77 M (-13.6%) |

Percentages are against wrapper + regex.

### Cold load, instructions, PL1

| Variant | Native | Wasm (V8) |
| --- | --- | --- |
| Built-in | 1,937 M | 4,500 M |
| DFA, 256 KiB budget, regex lazy | 1,742 M (-10%) | 4,162 M (-7.5%) |
| DFA, 1 MiB budget | 1,644 M (-15%) | 4,032 M (-10%) |
| DFA, 4 MiB budget | 1,308 M (-32.5%) | 3,676 M (-18%) |

Regex compilation is about three quarters of load: 409 of 533 ms natively and 749 of 1,045 ms in Wasm (in-process wall time on the loaded host). Validating `from_bytes` for 257 DFAs took 4.7 ms natively and 14 ms in Wasm. The 63 instances with no DFA at 1 MiB still cost 254 ms of the 409 ms.

### Why the gain is small

- A benign request makes 3,263 `@rx` calls over 25,785 bytes, about 8 bytes per call, with 21 hits. Scanning is not the cost.
- Steady-state instruction profile, benign PL1 (`profile-pl1-benign-breakdown.txt`): rule, transaction and collection machinery 26.5%; heap allocation 24.9%; transformations 19.2%; regex crates 7.0%; `@rx` glue 4.2%; `from_utf8` 3.9%; `@pm` 2.5%.

## Caveats

- Instruction counts are not time. No trustworthy wall-clock comparison was made.
- Node's V8, not Envoy. Node needed `--no-turbo-fast-api-calls` to avoid a crash in its WASI layer; Wasm load figures include V8 compiling the module.
- The experiment's counting allocator adds a few instructions to every allocation, so the allocation share is somewhat overstated.
- The profile and the census timings were taken with a build that had `regex-automata/dfa-build` enabled, which also lets `regex` use full DFAs for very small patterns. The request and load tables above come from the corrected build; built-in cost differed by under 0.1% between the two. The `superseded-*` files are from the earlier build.
- Three request shapes, phases 1 and 2 only, one rule set.
- The model comparison is from reading source. ModSecurity was not built, run or benchmarked, and its nginx and Apache connectors were not read.
- Not tried: minimized DFAs, sparse DFA search speed, multi-pattern automata, deduplicating identical patterns.
- The wrapper decodes invalid UTF-8 with `from_utf8_lossy`, which differs from the engine's `RegexText`; all test inputs were valid UTF-8.

## Reproduce

```sh
cd docs/research/rule-bytecode-research/exp
export CARGO_TARGET_DIR=<scratch-dir>/target   # keep build output outside the repository
cargo build --release --offline --features census   # census only
"$CARGO_TARGET_DIR"/release/rxexp census ../../../../envoy-coraza/crs <dfa-dir>
cargo build --release --offline                      # engine runs: no census feature
cargo build --release --offline --target wasm32-wasip1
perf stat -e instructions:u rxexp one <crs> <dfa-dir> 1048576 1 dfa benign 200
node --no-turbo-fast-api-calls run-wasi.mjs rxexp.wasm <crs> <dfa-dir> one /crs /dfa 1048576 1 dfa benign 100
```

The scratch target directory and the generated DFA files were deleted after the run.
