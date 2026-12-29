# Formal Verification

This directory contains the formal-verification artefacts, each anchored
on its own TLA+ spec and a Python check of the implementation against it:

| Artefact | Specifies | Detailed README |
|---|---|---|
| **Assertion verification pipeline** (`VerificationPipeline.tla`) | The lifecycle of an assertion through Tier 1 (mechanical) and Tier 2 (semantic/LLM) checks, plus reverify-mode semantics. | This README. |
| **Tier-2 runner-side rendering** (`Tier2RunnerSide.tla`) | The single-path tier-2 prompt-injection defense: per-call boundary token freshness + secrecy, trusted instruction placement outside the boundary, data-isolation of attacker-controlled inputs inside the boundary, and the absence of any legacy tier2_prompt / tier2_boundary_token wire fields. Five invariants T1–T5. | This README. |
| **Chunked submission** (`ChunkedSubmission.tla`, proofs `ChunkedSubmissionProofs.tla`) | How a tier's results are split into submissions the platform accepts: every result submitted exactly once and in order (Partition, AllSubmitted), each submission's attested payload within `SUBMISSION_PAYLOAD_BYTES` or one result alone (Bounded), each submission's content hash and attestation over exactly its own assertions, as the platform recomputes it (HashBinds). TLAPS proves the four for every number of results, size and bound; TLC checks them with three mutants and two witnesses; `check_chunked_submission.py` drives the real `result_chunks` and `Runner._submit_tier` from every finished state of the module (54,432 states, the count equal to TLC's) and catches three code regressions. | This README. |
| **Repository containment and the file-access rule** (`RepoContainment.tla`, proofs `RepoContainmentProofs.tla`) | Every file the runner reads, counts or hashes on the platform's behalf lies in the repository (Contained) and is neither on the secret-file list nor one the checkout's VCS reports ignored or untracked (Permitted; `file_access.refusal`): a verifier's file parameter, a mechanism's file (`hook.mechanism_spans`), a cited span (`cited_spans`), a file the source digest hashes (`runner._source_digest`), a glob's matches (`test_exists`, tier two's source loading, through `safe_glob`) and a scope's files (`resolve_scope_files`), whatever the file system resolves a path to (`..`, absolute paths, links) and whatever the VCS answers, none included. Wherever in the repository a run is started, a cited span is taken from its root (AsNamed), CI states a file to be where it read it (StatedWhereRead), so what it says of a component is said of the right one, and a check's files are taken from the directory the workflow started the run in, whatever component is served (StaysWhereStarted). TLAPS proves them over every resolution function and every VCS answer; TLC checks them with fourteen mutants (each source's guard, the list asked of the name given rather than what it resolves to, the VCS never asked, a span or a stated place taken from where the run started, a component whose directory files are taken from) and three witnesses; `check_repo_containment.py` drives every entry point on two real trees (no VCS, a git checkout) with links out and in, listed files and an untracked one, starts whole runs at and below the root for each component and none, and catches eight code regressions. | `README.md`, "Which files the verifier reads". |
| **Originals and approvals** (`OriginalsAndApprovals.tla`, proofs `OriginalsAndApprovalsProofs.tla`) | Against a server that serves whatever it likes: a reader decrypts only the ciphertext their own CI made for that result of that run (OnlyAskedDecrypted), passes on only that run's key (OnlyRunKeyPassedOn), and is shown only the text their CI signed, which the inner signature proves by itself (ProvenAlone, ShownIsSigned) and which is shown when genuine, whatever other keys are locked to the same reader (GenuineShown); a whole run or a shared result is locked only to a key `.mipiti/readers` lists for it where it was reviewed (OnlyListedGiven); CI runs only the work a listed approver signed, all of it, whatever the server adds, which it may only to a check on a platform target, and wherever it files it (OnlyApprovedRuns, AddedOnlyToTargets, AddedDecidesNothing), does nothing but that work (OnlyApprovedDone), and signs each result for the check it is of, whatever else was served under its id (AnsweredAsAsked); evidence an audit says is filed as approved was approved for that subject, with the text the subject has (ConfirmedAsApproved); a stored verdict is used again only where this repository's CI reached it, for that check over that evidence, naming the original it named (OnlyReachedReused); a report of unseen code opened as CI's is of the repository, ref and model asked for (OnlyAskedReportOpened); a run is taken only where the model and the results shown are those it signed (ShownAsSigned); a certificate speaks for a repository only where the service that issued it hosts that repository, and it names the commit (HostSpeaks). TLAPS proves them for any sets of runs, results, signers, approvers and hosts; TLC checks ten views (`originals_read`, `originals_prove`, `originals_give`, `approvals_admit`, `checks_answered`, `approvals_file`, `verdict_reuse`, `report_open`, `run_shown`, `certificate_read`) with 50 mutants and seventeen witnesses; `check_originals_and_approvals.py` drives the shipped functions through every state of the module with real keys, ciphertexts and signatures and catches 54 code regressions. | This README. |
| **Tests without keys** (`TestsWithoutKeys.tla`, proofs `TestsWithoutKeysProofs.tla`) | The commands that run a project's code (`attest-dependence`, `attest-reach`, `attest-construction`) start none of it where a Mipiti key could be read (NoKeyRead) and hand it none, the two they may hold themselves included, the attestations' signing key and CI's (NoKeyHanded); of the tests a fetched file names, only approved ones run, whoever altered the file (OnlyApprovedRan). TLAPS proves them for any keys, tests and length of run; TLC checks them with five mutants and three witnesses; `check_tests_without_keys.py` runs the shipped commands under every combination of keys and every file of tests, holds every `MIPITI_*` secret the package reads to one of `keyless`'s two lists, and catches five code regressions. | This README. |
| **The committed path key** (`PathKeyCopies.tla`, proofs `PathKeyCopiesProofs.tla`) | Who can open the key a repository's paths are encrypted with, when anyone may read every version of the file ever committed, and a merge or a hand may put together any lines and seal of earlier ones, or damage a copy: the file holds no key in clear (NothingInClear); a key made to shut a machine out was never given to it until someone let it in again (RemovedStayOut); everyone who opens the file has the same key in use (OneKeyInUse), and opens only a file a holder's command wrote whole (OpenedAsWritten); where it opens for one of those listed it opens for all, so a damaged copy is told to whoever runs a command next (OpensForAll); no command takes a machine off the list and leaves in use a key it has (NoneShed); CI's secret approves nothing (OnlyMachinesApprove). Putting an earlier version back whole is a reviewer's to refuse. TLAPS proves them for any machines, keys and length of run; TLC checks them with eight mutants and five witnesses; `check_path_key_copies.py` holds every state of the module as real files with real keys, their number equal to TLC's, runs each command in it, and catches nine code regressions. | `README.md`, "Setting a repository up". |
| **Filed statuses** (`FiledStatuses.tla`, proofs `FiledStatusesProofs.tla`) | What an audit may take from the statuses a package files, when the package files what it likes and holds whichever signed results it likes: every tier a passing audit counts was signed as passing, in the run it names, for the check as filed (FiledIsSigned); of the held results that speak of a tier, the one of the run that began last says it passed (NothingShownDenies); a verdict is of the evidence the first tier found, across a change of key included (JudgedWhatWasFound); and what an honest server files of the runs it took is refused nowhere (HonestPasses). TLAPS proves the first three for any number of runs, checks and fingerprints; TLC checks all four with nine mutants and five witnesses; `check_filed_statuses.py` holds the shipped audit to the module over every package (5,683,456 states, the count equal to TLC's) and the shipped runner over every run, and catches fifteen code regressions. | `README.md`, "Filed statuses". |
| **One key a machine** (`OneMachineKey.tla`, proofs `OneMachineKeyProofs.tla`) | A machine's key is kept in a keychain that may be locked, failing or not there, or in a file. A machine whose keychain was there at every command, answering or not, works with one key for ever (OneForEver), and a command run while it answers works with the only key held, refused where there are two (OneHeld): a second key would approve and open nothing in the repositories that list the first. TLAPS proves both for any keys and any number of commands; TLC checks them with two mutants and three witnesses; `check_one_machine_key.py` runs the shipped commands in every state of the module, their number equal to TLC's, in every way the keychain library shows that state (locked or not loading; not installed or finding none; refusing a key or losing it), and catches four code regressions. | `README.md`, "Setting a repository up". |
| **Parsers** (`ParserLoad.tla`, proofs `ParserLoadProofs.tla`) | A parser is compiled code loaded into the run: only the archive the package names by hash is opened (OnlyPinnedOpened), only a parser it names by hash is loaded, whatever is put in the directory and whenever (OnlyPinnedLoaded), a run never fetches one (RunsFetchNothing), and a language a run asked for and has no parser of is reported (AbsenceIsSaid). TLAPS proves them for any languages and length of run; TLC checks them with four mutants and three witnesses; `tests/test_parsers.py` holds `languages/parsers.py` to them, and CI loads every parser in the image with the network off. | `README.md`, "Parsers". |
| **What an exception names** (`ExceptionPlace.tla`, proofs `ExceptionPlaceProofs.tla`) | A reviewed exception of the sound witnesses is taken for one call, in a function whose text is the one it was read in. The check may run over any other version of the file: functions added, dropped, moved, changed or written twice. After a pass every flagged call can be given an exception of its own for a call of the same text (OnlyRead), and a file whose functions only changed order passes with no new review (MovedPasses). A change elsewhere that alters what a call is given is not in the model. TLAPS proves OnlyRead for files of any length; TLC checks both at three functions, with three mutants (an exception that names a line, one that names only the callee, one taken for every copy) and three witnesses. That each language's function text is read rightly is held by `tests/test_sound_exceptions.py`. | `README.md`, "Sound witnesses". |
| **Calls of a sink** (`SinkCalls.tla`, proofs `SinkCallsProofs.tla`) | Which calls the sound witnesses judge: those of the declared sink, of every name that stands for it, and of every function that hands its parameter on at a call a reviewer excused, with every call whose name is not shown failing the run. After a pass, no value that nobody judged or excused arrives at the sink, through any chain of functions and names (NoneReaches). That each language's calls and names are read rightly is not in the model: `check_sound.py`, `tests/test_sound_names.py` and `tests/test_sound_bindings.py` hold `languages/calls.py` to programs in every language read. TLAPS proves it for any scope; TLC checks every scope of two calls and one renaming over three names, with five mutants and three witnesses. | `README.md`, "Sound witnesses". |
| **Audit verifier** (`audit.tla`) | The compromised-platform threat model for `mipiti-verify audit`: identity pinning over every run a package shows, predicate pinning, what is shown held to what was signed, fail-closed validations: the invariants I1–I14 and V1–V17 over the verifier's verdict function. | [`audit-README.md`](./audit-README.md) |

The rest of this README covers the assertion-verification-pipeline
artefact. mipiti-verify's verification pipeline is formally verified
using TLA+ specifications with independent model checking, exhaustive
state exploration, and cross-checks against the real code.

## Why formal verification?

mipiti-verify runs in customer CI pipelines with access to source code, secrets, and deployment credentials. If the verification pipeline has a bug — for example, if an LLM response could override a mechanical check, or if a network error could silently produce a PASS — the consequences are severe: controls would appear verified when they aren't.

Traditional testing catches specific scenarios. Formal verification proves properties hold in **every possible state** the system can reach. The difference: tests say "these 50 scenarios work," formal verification says "no scenario exists where this property fails."

## What is verified

The TLA+ specification (`VerificationPipeline.tla`) models the lifecycle of an assertion through Tier 1 (mechanical) and Tier 2 (semantic/LLM) verification. Six security-critical invariants are proven to hold in every reachable state:

| Invariant | Property | Why it matters |
|-----------|----------|---------------|
| **I1** | Tier 2 never overrides Tier 1 failure | An LLM saying "looks good" can never override a mechanical check that says the code doesn't match. The non-LLM gate ensures deterministic verification can't be subverted by probabilistic AI. |
| **I2** | All error paths fail-closed | A network glitch, malformed response, or verifier crash produces FAIL, never PASS. No error can silently mark a control as verified. |
| **I3** | PASS requires Tier 1 pass | A control can only be verified if the mechanical check actually found the evidence. No shortcut to PASS. |
| **I4** | Submitted results were evaluated | Results are never submitted to the platform without both tiers completing. No unevaluated assertions slip through. |
| **I5** | Tier 2 only runs after Tier 1 | The semantic check never starts before mechanical verification completes. The pipeline always evaluates Tier 1 first, ensuring deterministic results are available before LLM evaluation. |
| **I6a** | Tier 1 failure skips Tier 2 (default mode) | Without `--reverify`, a mechanical check failure automatically skips Tier 2. No LLM resources wasted on already-failed assertions. |
| **I6b** | All assertions get Tier 2 evaluated (reverify mode) | With `--reverify`, every assertion gets a fresh Tier 2 result — including Tier 1 failures. No stale data. The platform requires both tiers to pass, so Tier 2 alone can never promote a Tier 1 failure to PASS (guaranteed by I1). |

## How it works

The verification uses a three-layer approach:

### Layer 1: Design verification (TLA+ / TLC)

`VerificationPipeline.tla` defines the pipeline as a state machine:
- **States**: each assertion has a Tier 1 result (pending/pass/fail), Tier 2 result (pending/pass/fail/skipped), error status, and submitted flag
- **Actions**: RunTier1Pass, RunTier1Fail, RunTier2Pass, RunTier2Fail, SkipTier2, HandleError, SubmitResults
- **Invariants**: the six properties above

TLC (the TLA+ model checker, developed by Leslie Lamport) independently explores every reachable state and verifies every invariant holds. TLC runs on both configurations (default and reverify) using separate `.cfg` files. TLC is a completely independent tool — if the Python checker has a bug, TLC still catches design flaws.

### Layer 2: Exhaustive state exploration (Python BFS)

`check_pipeline.py` implements breadth-first search over all reachable states for both modes: default (130 states, 193 transitions) and reverify (306 states, 501 transitions). At each state, it checks all invariants appropriate to the mode. This is the same exhaustive approach used for the Mipiti platform's assurance engine.

### Layer 3: Implementation cross-check (real code, real files)

The formal checker doesn't just verify its own model — it calls the **real** verifier functions with **real** files on a **real** filesystem:

- **Model-based testing**: for each of the 130 reachable states, creates temporary files, calls the real `_verify_tier1` and `_verify_tier2` functions, and verifies the invariants hold on the real results. No mocks.
- **Cross-checks** (22 configs): verifies fail-closed behavior (path traversal, bad regex, missing files), determinism (same inputs → same outputs), evidence requirement (PASS only with actual evidence), and assertion isolation (verifying one assertion doesn't affect another).
- **AST structural proofs** (6 properties): analyzes the source code structure to prove properties hold for ALL inputs — `_verify_tier1` catches all exceptions, `_verify_tier2` returns skipped without a provider, `safe_resolve_path` rejects path traversal, `safe_regex_search` uses RE2, symlinks are rejected, and regex has timeout enforcement.

## What this guarantees

If all three layers pass (which CI enforces on every commit):

1. **The design is correct**: no sequence of actions can violate the six invariants (TLC proves this)
2. **The code matches the design**: the real verifier functions produce the same results as the formal spec for every reachable state (model-based testing proves this)
3. **Safety properties hold structurally**: error handling, path confinement, and regex safety are enforced by code structure, not by testing specific cases (AST proofs prove this)

Together: **the verification pipeline is provably correct** — not just tested, proven.

## Running the verification

```bash
# Python BFS + cross-checks + model-based testing + AST proofs
python formal/check_pipeline.py

# TLC independent verification (requires Java)
curl -sL https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar -o formal/tla2tools.jar
java -jar formal/tla2tools.jar -config VerificationPipeline.cfg -workers auto VerificationPipeline.tla
```

Both run automatically in CI on every commit (see `.github/workflows/ci.yml`).

## Exhaustive checks over the verifiers, the types and the adapters

Four further checkers close the gap between "the pipeline is correct" and
"every part the pipeline is built from is correct". Each is exhaustive
over a finite space rather than sampled, cross-checks the real code against
an independent oracle, and prints one `VERIFIED` line per property. Each
also runs as an ordinary test (`tests/test_formal_verifiers.py`,
`tests/test_formal_types.py`, `tests/test_formal_evidence_records.py`,
`tests/test_formal_adapters.py`, `tests/test_formal_sound.py`), so CI runs
them on every push without a separate step.

| Checker | Proves | Space |
|---|---|---|
| `check_verifiers.py` | Every registered structural verifier passes only when its condition holds, fails when it does not, fails closed on a path that leaves the project root or a pattern the linear-time engine rejects, and fails on a missing input. The verdict of every equivalence class is computed by an independent specification and compared with the verifier's. `test_attested` is enumerated over the facts that decide it (attestation present, commit bound, run outcome, selection non-empty, something passed, the named test's own status, recorded environment, whether a signature was possible) against a fact-derived oracle. A verifier registered without classes fails the run. The two sound witnesses are covered by the ground-truth programs of `check_sound.py`, run from here so registry coverage is exhaustive. Structural proofs over the source (no PASS on an error path, safe file access, safe regex) hold for all inputs. | 30 verifiers, 186 classes, 62 structural checks |
| `check_types.py` | T1 every catalogue type has a structural verifier (or an explicit, reasoned exemption). T2 the parameters each verifier reads, found with `ast` through the helpers it hands `params` to, are the parameters the catalogue declares: a key the verifier requires is catalogue-required, every catalogue-required key is read by the verifier or (for tier-2-only inputs) by the runner, and every optional read is declared or in an allowance that is itself checked against the code. T3 templates and registered types are in bijection and every template uses only the variables the runner supplies (read from the runner's render call). T4 every template, rendered for every subject, carries the fail-closed clause and the injection-refusal clause. T5 every registered type has exactly one evidence class, stated in the registry, and it is one of the declared vocabulary. T6 one mechanism-kind vocabulary across the catalogue, the verifier and the adapters. T7 the soundness class the registry states for a type is the class the catalogue declares for it, and the two vocabularies are the same set. T8 one sink vocabulary: the safe forms a value may take at a guarded position and the kinds of site a sink may be declared as are the same names on both sides, the published params offer exactly those names, and each one is put through the engine's own params reader (which refuses a name outside either vocabulary). | 30 types x 8 properties |
| `check_evidence_records.py` | How the three signed records compose into one `test_attested` verdict, over every combination of their states through the real verifier: R1 a pass comes only from a test-result record at the verification commit naming the test passed (a reach or dependence record never evidences a pass). R2 `evidence_hash` is the record's definition hash when present, empty otherwise. R3 `reached` comes from the test-result record's own per-test coverage, else from a reach record at the same commit naming the same (or no) mechanism that was run, else unknown. R4 `depends` comes only from a dependence record at the same commit naming the same mechanism that was run, else unknown. R5 no mechanism on the assertion, no facts. R6 an entry with a `reason` (not run) never yields False. R7 a suite-scope reach record (`reach_scope = "suite"`, one whole-suite run) never sets `reached`; when the fact stays unknown with one present, the verdict says so. R8 the enumeration exercises the whole record schema: every field `schemas/test-result-v1.schema.json` declares (record-level optional fields, every per-test field, every nested field) is carried by at least one enumerated statement, and no enumerated statement carries a field the schema does not declare, so a schema addition without an axis value, or an emitted field the schema has not caught up with, fails the run. | 8 axes, 17640 combinations |
| `check_sound.py` | The flagged set of the sound-witness engine is a SUPERSET of what is unsafe. S1 every site a program declares unsafe by construction is flagged; S2 the verdict is PASS exactly on the programs with no unsafe site, a scope the engine can read, and no safety resting on a fact the engine does not read; S3 a refusal states which fixed reason it is (an unreadable or empty scope, a file with no language, a file the parser rejects or has no parser for, a link in the region an entry searches, a sink set that did not close over the scope, a sink that does not occur, an exception matching no flagged site, an exception list longer than the sites examined, and a run whose every flagged site is an exception with nothing admitted by form); S4 a program that is safe only by what the callee does with a value it accepts is refused and the report says what to declare instead, so a build that started passing one would fail here. The program grammar is fixed and runs in full on every invocation: a build that cannot read one of its languages fails the checker rather than dropping that language's programs and printing the same banner over a narrower claim. Self-validating: each of the four enumeration features (alias tracking, wrapper discovery, escape hatches, stores to a named target) is switched off in turn and the run FAILS unless the mutant loses a site S1 requires. | 67 programs across Python, JavaScript, Go, Rust, SystemVerilog and VHDL |
| `check_adapters.py` | A1 a mutated file is restored byte-for-byte on normal exit and when the block raises. A2 a mutation changes the file and only within the named definition's lines (plus the documented extras), cross-checked against the parser's span. A3 the compile check runs before the test, on the mutated tree; a failing check is `error` and the runner is never invoked. A4 an uncommitted or unversioned file is refused as `error` and never rewritten. A5 the parser isolates every fixture definition as `symbol`; with the parser unavailable the fallback declines or reports `block` (the HDL keyword scanner: `symbol`), with the documented span. A6 one table of executed lines written in every accepted coverage format reads back identically from both readers. A7 every adapter maps every exit status to exactly `passed` / `failed` / `error`, per its documented table, and in suite mode every JUnit status (and an absent test) maps to the documented outcome and reason. A8 a mutation runs only on an exactly located span: with the parser unavailable, every fixture the fallback locates as a `block` (or not at all) is refused with the documented reason, and every fixture it still isolates as `symbol` (the HDL keyword scanner) is mutated as with the parser. A9 the hook strategy credits dependence only with a marker for the mechanism inside its exactly located span (outside, another file, another mechanism, or absent refuses with the documented reason), and a failing control run records `error` for every pair with no pair run. | 11 mutation fixtures, 12 adapters, 8 exit statuses |

```bash
python formal/check_verifiers.py   # ALL VERIFIER PROPERTIES VERIFIED
python formal/check_types.py       # ALL TYPE PROPERTIES VERIFIED
python formal/check_evidence_records.py  # ALL EVIDENCE RECORD PROPERTIES VERIFIED
python formal/check_adapters.py    # ALL ADAPTER PROPERTIES VERIFIED
python formal/check_sound.py       # ALL SOUND WITNESS PROPERTIES VERIFIED
```

Two of the properties need something beyond this package and say so
rather than passing silently: `check_types.py` T1-T2, T6-T8 need the assertion
type catalogue (`mipiti_mcp.assertion_types`, or a sibling `mcp-server/`
checkout) and print `NOT ESTABLISHED` without it; the parser arm of
`check_adapters.py` A2 and A5 needs the `[ast]` extra and its parsers
(`mipiti-verify parsers install`) and prints `NOT ESTABLISHED` without them.
The exit status is 0 in both cases; the tests assert the wording, so the
gap is visible in the log.

## Files

| File | Purpose |
|------|---------|
| `VerificationPipeline.tla` | TLA+ specification — the formal design (both modes) |
| `VerificationPipeline.cfg` | TLC configuration — default mode (reverify=false) |
| `VerificationPipeline_reverify.cfg` | TLC configuration — reverify mode (reverify=true) |
| `Tier2RunnerSide.tla` | TLA+ specification — tier-2 runner-side rendering invariants T1–T5 (freshness, secrecy, trusted instructions, data isolation, no legacy fields) |
| `Tier2RunnerSide.cfg` | TLC configuration for `Tier2RunnerSide.tla` |
| `check_pipeline.py` | Python checker — BFS + cross-checks + model-based testing + AST proofs (runs both modes) |
| `check_verifiers.py` | Exhaustive equivalence-class check of every registered structural verifier against an independent spec, plus the `test_attested` fact space against a fact-derived oracle |
| `check_types.py` | Type-design invariants T1-T8: catalogue coverage, param-spec agreement (via `ast`), template bijection and variables, fail-closed + injection clauses on every rendered prompt, evidence class, mechanism-kind and sink vocabularies |
| `check_evidence_records.py` | Evidence-record composition R1-R7: which of the test-result, reach and dependence records may supply the pass and each fact, exhaustively over their states; R8: the enumeration and the record schema declare the same fields |
| `check_sound.py` | Sound-witness engine: the flagged set is a superset of the ground truth each program declares, over a grammar of small programs in Python, four tree-sitter languages and two hardware description languages, with a regression self-validation that each enumeration feature is load-bearing |
| `check_adapters.py` | Adapter invariants A1-A9: byte-exact restore, confined mutation, compile gate before run, dirty-file refusal, parser/fallback agreement, coverage-reader agreement, total and closed outcome mapping, mutation only on an exactly located span, hook credit only with the location proof and a passing control run |
| `audit.tla` | TLA+ specification: audit verifier's compromised-platform defense (invariants I1–I14 and V1–V17) |
| `audit_main_*.cfg`, `audit_bind_*.cfg` | TLC configurations for `audit.tla` (see [`COMPOSITION.md`](./COMPOSITION.md)) |
| `audit-README.md` | Detailed README for the audit-verifier formal artefact (threat model, invariant catalogue, pin-layering table, BFS coverage in CI with real Fulcio) |
