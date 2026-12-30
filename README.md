# mipiti-verify

Turnkey CI verification for [Mipiti](https://mipiti.io) threat model assertions. Security controls that never drift.

## Install

```bash
pip install mipiti-verify[all]      # OpenAI + Anthropic support
pip install mipiti-verify[openai]   # OpenAI only
pip install mipiti-verify[anthropic] # Anthropic only
pip install mipiti-verify           # Tier 1 only (no AI provider)
```

### Parsers

Python is read with Python's own parser. Every other language is read with a tree-sitter parser from the extra `mipiti-verify[ast]` (part of `[all]`). Install the parsers once per release, after the package:

```bash
mipiti-verify parsers install   # this platform's parsers, each checked by hash
mipiti-verify parsers check     # loads each one; fails if any does not load
```

The package names each parser, and the archive it comes from, by SHA-256. `install` is the one command that fetches them; every other command reads the installed files, checks each one's hash again before loading it, and never fetches one. A parser that is absent or differs is not used, and the run says which and why. They go in your cache directory, or where `MIPITI_PARSERS_DIR` says; `--archive <file>` installs from a copy of the archive, for a machine with no network. The GitHub Action and the published container image already hold them.

## Commands

### `run` — Verify assertions against a model

```bash
# Verify all models in the workspace (recommended)
mipiti-verify run --all \
  --api-key $MIPITI_API_KEY \
  --tier2-provider openai \
  --tier2-model gpt-6-luna \
  --project-root .

# Verify a single model
mipiti-verify run <model_id> \
  --api-key $MIPITI_API_KEY \
  --tier2-provider openai \
  --project-root .
```

API keys are workspace-scoped — `--all` verifies every model accessible by the key that is bound to the repository the verifier runs in: a model whose provenance names another repository is skipped with a notice, one that names this repository has every coverage gap reported, and one that names none is reported only if it has at least one assertion bound here (otherwise a single line says so).

**Code an answer cites.** An answer to a model's behavioural question may cite the lines of code it was read from: the code never leaves your machine, not even to be hashed. `mipiti-verify cite src/auth.py:40-44` prints a JSON array holding one encrypted citation, the path, the lines and their digest together, the form an answer's `cites` takes; the digest is SHA-256 of the lines, each with its trailing whitespace stripped, joined by line breaks. On every run, `run` reads each cited span on the checkout (for `cite` and `run` alike, paths are from the root of the repository, whatever `--project-root` is) and reports it:

| Status | Meaning |
|---|---|
| `unchanged` | the lines at the cited range hash to the cited digest (trailing whitespace ignored) |
| `moved` | the same lines stand elsewhere in the file; the span takes the new range and the answer stays confirmed |
| `changed` | the file stands and the lines are nowhere in it |
| `missing` | no file stands at the path |
| `refused` | the file-access rule below refuses the file, so it is not read |
| `unverifiable` | the span carries no digest to compare against; nothing is read for it |
| `unchecked` | past the 500 spans one run reads; the run prints how many |

An answer with a `changed`, `missing` or `refused` span is shown on the model as unconfirmed, and what it established credits nothing until the answer is re-confirmed against the code as it is now, or corrected. The run's summary counts each status (`cited_spans`) and prints a line when spans changed. Reading or reporting the spans never changes the run's verdicts, and a dry run or a developer key reports none.

**Code a decision cites.** A decision on a model that lowers what is owed (a finding dismissed, a risk accepted, an attestation) may cite the code it rests on, and is followed the same way. While a cited span reads `changed`, `missing` or `refused` the decision is not in force: the model shows it as waiting to be reconfirmed. Code put back restores it. Only a run on the default branch that signs its report with Sigstore moves a decision (in GitHub Actions, `permissions: id-token: write`), so work on a branch never does; such a run prints what merging it would change (`decisions_would_change`). The default branch is read from the CI (`SOURCE_DEFAULT_BRANCH` where the runner is neither GitHub nor GitLab).

What leaves the checkout: a status per span, saying whether the cited code still stands there, and for a moved one its new citation, encrypted. The platform holds a citation it cannot read, and a span this repository's key does not open belongs to another repository and is not reported.

### Setting a repository up

Mipiti is sent no path, line number, value or code of your repository, and CI runs only what someone on your side approved. That takes three small files, committed by pull request. They hold public keys and encrypted copies, never a secret:

| File | Holds |
|---|---|
| `.mipiti/path-key` | who can open the key paths are encrypted with: one line a machine, and one for CI, each with a public key and a copy of the path key that only its private key opens |
| `.mipiti/approvers` | who may approve what CI runs: one line a machine, a name and an Ed25519 public key |
| `.mipiti/readers` | who can open the explanations as the judge wrote them: one line a machine, a name and an ML-KEM-1024 public key. `results-only` after it lists someone who opens only what is shared with them. Optional |

```bash
mipiti-verify init --name alice-laptop --reader   # once a machine: makes what is missing, names what to commit
mipiti-verify path-key new-ci-key --store 'gh secret set MIPITI_CI_KEY'   # once a repository: CI's own key
mipiti-verify protect <model_id>                  # encrypts the paths a model holds, and approves its assertions
mipiti-verify approve <model_id>                  # approves assertions written since, listed in full first
```

**Two secrets, neither in the repository.** Each machine has one, from which its approval key and the key that opens what is encrypted for it are derived. It stays in the operating system's keychain, or in an owner-only file outside the repository where there is none; a container is given it in `MIPITI_MACHINE_KEY`. A keychain that is locked may hold the key already, so no second one is made: unlock it and run the command again. A machine whose keychain can never be unlocked, such as a server, sets `PYTHON_KEYRING_BACKEND=keyring.backends.fail.Keyring` for `init`, which then keeps the key in the file. CI has one of its own, `MIPITI_CI_KEY`, held in your CI's secret store. It opens the path key and nothing else: it cannot approve what CI runs.

**Who can open the path key.** On a machine new to the repository, `init` adds a line that waits. Once that line is committed, someone who has the key gives it a copy:

```bash
mipiti-verify path-key list              # everyone listed, with the fingerprint of each key
mipiti-verify path-key add bob-desktop   # gives a waiting machine its copy; compare the fingerprint with Bob's
mipiti-verify path-key remove bob-desktop   # and makes a new key it is not given
mipiti-verify path-key rotate            # a new key, for everyone who has the one in use
mipiti-verify path-key retire <key id>   # drops an earlier key, and what it encrypted no longer opens
```

After a new key, run `protect` for each model, which encrypts again what the earlier key encrypted. Citations are the exception: the next CI run on the default branch writes them again, since only a run shows that the lines are the same. A run signed with Sigstore also says that each baseline of the `seen` check in its branch's history still stands where it did. So before `path-key retire`, let CI run on the default branch and on every other branch you keep; a baseline no such run looked at is declared again. The file is sealed with the key in use, so a merge of two changes to it, or an edit by hand, opens nothing until someone settles it. Take the file whole from one side and make the other change again, or run `path-key rotate`, which lists everyone and asks before it gives them a new key. Two things nothing can undo: a machine removed still opens what it could open before, and a pull request that puts back an earlier version of the file puts back who it listed, so review such a change as you would a new line. `path-key remove` names the other files that still list the machine: take its line out of those too, in the same pull request.

**Protect `.mipiti/` as you protect your workflow files.** These files are read at these paths, from the root of the repository at the commit CI runs on; no option or variable moves them. Whoever can change them decides who approves what CI runs and who is given the explanations and the path key, so have a change to them reviewed by the people you trust with that. On GitHub, name owners for the directory and for `CODEOWNERS` itself, and turn on "Require review from Code Owners" for the default branch, without which the file only suggests reviewers:

```
# .github/CODEOWNERS
/.mipiti/             @your-org/security
/.github/workflows/   @your-org/security
/.github/CODEOWNERS   @your-org/security
```

GitLab has the same in its own `CODEOWNERS`, with "Require approval from code owners" on the protected branch. Review protects the branch a change is merged into: before that, a run on another branch uses the files that branch holds, so keep your keys and the runs you rely on to the protected branch. One list serves the whole repository; a monorepo's teams share it.

- **References.** A path, a glob, a module file's name, a cited range or an expected hash is sent as `mp1.<key id>.<ciphertext>`. The same path always gives the same reference, so Mipiti can tell that two are equal, and nothing more. A public repository's paths can be read in the repository itself.
- **Approvals.** `run` and the `attest-*` commands read and run nothing for an assertion no listed key approved exactly as it stands: it is reported `skipped`, with the reason, and proves nothing until it is approved. No option turns this off. An approval also names what the assertion is evidence for: the control, assumption or functional test, and its text at the time. An assertion filed elsewhere since, or whose control was reworded, still runs. `audit` names it, and `approve` lists it to be approved again. Whether evidence is enough for a control is Mipiti's judgement, which you can check by reading the two together. Removing a line from `.mipiti/approvers` stops what that key approved. With `--yes`, `protect` and `approve` need `--expect` and the digest printed beside the list that was read.
- **What a result says.** Copied code, values, paths and line numbers are removed from a result's text before it is signed and sent, by comparing it with the source the check read. Names of functions and classes stay. Copies are what it removes: a judge's own description of what the code does is sent. Fingerprints of files are keyed.
- **A request of your own.** `mipiti-verify protect-json request.json` prints a JSON request with its paths encrypted and its assertions approved. Say what the assertions are evidence for beside them: `{"evidence_for": {"id": "CTRL-01", "text": "the control's text"}, "assertions": [...]}`. It is signed, and left out of what is printed. Descriptions, notes and patterns are printed as they are written: nothing looks for a path or for code in them, so say there what the code does and name no file. A field meant for a path, a citation or line numbers is encrypted, or the request is refused with the field named and nothing is printed. The command contacts nothing.
- **What changed.** `mipiti-verify changed <model_id> --since <commit>` prints how many files changed in each component, naming none.

### Opening the original explanations

Where `.mipiti/readers` lists anyone, each run also sends the judge's text unfiltered, encrypted for them alone. Mipiti stores it and holds no key to it. The run signs the texts, encrypts them together with that signature, then signs the results that name the encrypted copies, with its CI identity or your own key. A run with nothing to sign with sends the filtered text only, and says so.

```bash
mipiti-verify open <model_id>                          # a page served by your own machine
mipiti-verify readers new-key bob-desktop              # on Bob's machine: prints the line to add by pull request
mipiti-verify readers add bob-desktop <model_id>       # by someone who can open them: the earlier runs too
mipiti-verify share <model_id> <assertion_id> --with acme-auditor   # chosen results only
mipiti-verify readers remove bob-desktop <model_id>    # later runs are not encrypted for it
```

`readers add` and `share` give access only to a name `.mipiti/readers` lists on your repository's default branch, which they ask your `origin` for: a line in your working tree or on another branch is not enough, and no key is taken on the command line. Someone listed `results-only` is given no run, only what is shared with them.

`open` shows a text only where it matches what your repository's CI signed. The repository is taken from your checkout (or `--repo HOST/OWNER/NAME`), never from the server. Runs signed with a key of your own need `--trusted-key`, your copy of its public half. Removing a reader cannot take back what it opened before.

So that no person has to be the only reader, a key can be held wrapped by your cloud's key service. `readers new-service-account NAME --wrap COMMAND --output FILE` hands a new private key to your command on standard input, writes only what the command returns, and prints the public line. `open`, `share` and `readers add` take the key back with `--service-account FILE --unwrap COMMAND`.

### Which files the verifier reads

One rule covers every file the verifier reads because the platform named it: an assertion's file, a scope's files, a glob's matches, a mechanism's file, the files the source digest hashes, and the code an answer cites (`run`, and `cite` on your machine). A file the rule refuses is never opened, hashed or sent.

1. **Inside its root.** The path, and what it resolves to through any link, lies under the root it is taken from. Cited code is taken from the root of the repository, an assertion's files from the project root your workflow sets. Nothing the platform serves moves either. A file over the reader's size cap is not read.
2. **Not a secret-bearing file.** Matched case-insensitively against the path named and the path it resolves to, so a link cannot reach one under another name:
   - `.env*`: every one, `.env.example` and `.envrc` included, since which is a template is a judgement no rule makes, and verifying behaviour never needs one read
   - `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`
   - `id_rsa*`, `id_dsa*`, `id_ecdsa*`, `id_ed25519*`
   - `.npmrc`, `.pypirc`, `.netrc`, `_netrc`, `.git-credentials`, `.docker/config.json`
   - `gha-creds-*.json`, `application_default_credentials.json`, `.aws/credentials`, `.aws/credentials.json`, `.gcp/credentials.json`, `.azure/credentials.json`, `.azure/accessTokens.json`
   - `kubeconfig`, `*.kubeconfig`, `.kube/config`

   Directories such as `.github` stay readable.
3. **Not ignored or untracked, where a VCS can say.** Where the checkout is a git, Mercurial or Subversion working copy and its command is installed, a file it reports ignored or untracked is refused too. This only ever refuses more: without a VCS, or where it fails, rules 1 and 2 alone apply and nothing else changes. The action's image carries git, and the verifier marks the checkout it reads (that one directory alone) as safe for git, since in the container the checkout belongs to the runner's user.

An assertion whose file the rule refuses fails with `file refused by <rule>: <path>`; it never passes or is skipped. A glob leaves a refused match out, since its matches only count toward a pass. A scope holding a secret-bearing file is refused, naming it; where a VCS answers, a file it reports ignored or untracked is not source and is not part of the scope. The source digest records a refused file as refused and never hashes it.

### `verify` — Check a single assertion locally

```bash
mipiti-verify verify function_exists -p file=app/auth.py -p name=verify_token
mipiti-verify verify pattern_matches -p file=nginx.conf -p pattern="Strict-Transport-Security"
mipiti-verify verify dependency_exists -p manifest=requirements.txt -p package=bcrypt
mipiti-verify verify import_present -p file=app/main.py -p module=fastapi
```

No API key needed — runs Tier 1 locally against your codebase.

### `check` — Verify assertions from a JSON file

```bash
mipiti-verify check assertions.json --project-root .
```

Offline batch verification from a JSON file. No API key needed.

### `sites` — List the flagged calls as exceptions to review

```bash
mipiti-verify sites assertion.json --project-root .
```

`assertion.json` holds one `sink_default_deny` or `typed_boundary` assertion, its paths written out. The command prints an `allowlist` entry for every call its check flags that no entry excepts yet, and on standard error where each call stands and why it is flagged. It runs on your machine alone, with no API key, and sends nothing. Whoever reviews a call adds the `reason` and `reviewed_by`; an entry without both is refused. Then run it again with the entries in the assertion: where one excepts a call that hands on its function's parameter, that function's callers are judged in its place, and those flagged are listed then. The digest in `site` is encrypted with the paths before the assertion leaves your machine.

### `list` — Show pending assertions

```bash
mipiti-verify list <model_id> --api-key $MIPITI_API_KEY
```

Counts what waits in each tier for this repository (`--repo` names another), by the control, assumption or functional test it is evidence for.

### `report` — Show verification results

```bash
mipiti-verify report <model_id> --api-key $MIPITI_API_KEY
```

Shows Tier 1/2 pass/fail counts, control verification status, drift detection, and sufficiency status.

### `audit` — Verify signed reports

```bash
mipiti-verify audit report.html
mipiti-verify audit audit-package.json
mipiti-verify audit audit-package.json --full
```

Independently verifies ECDSA document signatures on exported HTML reports and JSON audit packages. Validates OIDC provenance, content integrity, and per-assertion reasoning.

**Output modes.** The default output is a verdict-first workpaper summary: the verdict line, the trust contract, one line per contributing run, the producer-disclosure cross-check, an itemized Caveats section (each with its remediation hint), per-control pass/fail counts, condensed composition aggregates, and the compact cryptographic evidence blocks. Detail auto-expands only for elements that fail or degrade — a failed assertion prints its full row, a hash mismatch prints expected vs. recomputed hashes, an unverifiable run keeps its explanation — so a clean report is short and a problem report shows exactly the problem. `--full` restores the exhaustive listing in verification order (per-assertion detail, per-CO composition enumeration, inheritance-binding rows, the provenance-health panel). Exit codes are identical in both modes; scripted consumers should gate on the exit code.

**Bundle binding.** When an audit package carries a Sigstore bundle, the envelope must also carry `content_integrity.bundle_bind_hash` — the explicit hash the verifier compares against the bundle's in-toto Subject digest (no canonicalisation, no rehashing). Older envelopes that omit this field are rejected. Re-export the audit package from a current Mipiti build to obtain the bundle-bind coverage.

### `design-bundle` — Verify a design proof bundle, and re-check its proofs

```bash
mipiti-verify design-bundle design-proof-bundle-<model>-v<n>.tar.gz
mipiti-verify design-bundle design-proof-bundle-<model>-v<n>.tar.gz --recheck
mipiti-verify design-bundle design-proof-bundle-<model>-v<n>.tar.gz --recheck --sample 20 --seed 7 --jobs 4
```

A design proof bundle is the archive a model's behavioural model is downloaded as: every obligation with what decides it (a certificate, a proof, or the judge), the certificates and proofs themselves, and a manifest signed by the platform over every file's hash. Without `--recheck` the command checks, with no tools:

- the platform's signature over the manifest, by the key the platform's JWKS publishes under the bundle's fingerprint (`--key-url` for another instance; `--platform-pubkey <pem>` for a key you hold);
- every file against the manifest's hash, and no file the manifest does not name; the archive is read without extracting it, regular files under `design-proof-bundle/` only;
- the coverage the manifest states, counted again from the obligations it lists; that every obligation decided by a certificate or proof has it, of that obligation and its kind; and that an objective stated satisfied by design rests only on such obligations;
- that each certificate is about its module and its claim: the invariant's module extends only the certificate's module and Apalache, its `Prop` is the module's own claim, it binds the module's constants to values and nothing else, and the states its step and property checks start from are the invariant's own; and that each proof assumes and omits nothing, proves the certificate's invariant, and proves the claim of every behaviour of the module.

`--recheck` then runs Apalache's three checks on every certificate (the invariant holds initially, every step keeps it, it implies the property), with two witnesses that they are not vacuous (a state of the module's initial predicate exists, and a state the step and property checks start from exists), and `tlapm` on every proof, every obligation of which must close. The commands are the ones the platform ran, built by the verifier; nothing in the bundle is executed, `recheck.sh` included. `--sample K --seed S` re-checks K obligations drawn by a seed you choose, so another reader can draw the same ones; `--jobs N` runs N at once.

The checkers run in the tools image this release pins (`--tools image`), with the network off, as an unprivileged user, on a copy of the files: Apalache 0.62.4 on Java 21, `tlapm` 3edc73c with Z3 5.3.0. The image is built in this repository from [`design-check/Dockerfile`](design-check/Dockerfile), from public sources pinned by commit or digest, and published as `ghcr.io/mipiti/mipiti-design-check` with a build provenance attestation (`gh attestation verify oci://ghcr.io/mipiti/mipiti-design-check@<digest> --repo Mipiti/mipiti-verify`). To use an image you built yourself from that file, pass `--image <tag>`; to use tools installed on your machine, `--tools local` (`APALACHE_JAR` or `apalache-mc` on PATH with Java 21, `TLAPM` or `tlapm` on PATH with Z3 on PATH). Either way the verifier checks each tool is the pinned release before it runs. The default, `--tools auto`, uses installed tools where both are present and the image otherwise.

What a verified bundle shows, and what it does not: each certificate shows its invariant holds for the module within the scope recorded in the module's constants, and each proof shows it at every scope. The module is the platform's compilation of the behavioural model as confirmed, and the bounds of the symbolic state a step check starts from are the platform's choice. An availability claim, which is about eventually answering, is certified through `Answerable`, a property of states the platform has shown once implies it. The bundle states neither that the system is secure nor that the behavioural model is the system.

Exits 0 when everything holds (and, with `--recheck`, every certificate and proof selected was re-checked); 1 otherwise.

### `attest-tests` / `attest-dependence` / `attest-reach` — Record test evidence in the test job

```bash
pytest --junitxml=report.xml
mipiti-verify attest-tests --junit report.xml --coverage coverage.json
mipiti-verify attest-dependence --pair tests/test_auth.py::test_token_required=app/auth.py::require_token
mipiti-verify attest-reach --pair tests/test_auth.py::test_token_required=app/auth.py::require_token
```

`attest-tests` reads the report your test step wrote and signs it; it runs nothing. `attest-dependence` and `attest-reach` are the two opt-in commands that **run tests**: each named test once, with its mechanism disabled (does the test fail without it?) or alone under coverage (which lines of the mechanism's file does it execute?). Both go through the project's runner adapter (pytest, jest, vitest, mocha, go, cargo, maven, gradle, dotnet, rspec, phpunit, or a `--run-cmd` for simulators; `--suite-cmd` + `--suite-junit` for a harness that runs everything at once) and belong with your tests, in a step that holds neither the Mipiti API key nor a provider key: a test, or anything it imports, can read whatever its process holds, or print it into the log. See [Dependence and reach in a job of their own](#dependence-and-reach-in-a-job-of-their-own), [Test-result attestations](#test-result-attestations-test_attested) and [Runners](#runners).

### `attest-construction` / `attest-allowlist-review` — Record what only your build can settle

```bash
mipiti-verify attest-construction --boundary-type SafeSql --probe probes/safe_sql_from_variable.rs
mipiti-verify attest-allowlist-review --allowlist allowlist.json
```

Two facts a sound witness cannot establish by reading the repository, signed with the same identity ladder as every other statement.

`attest-construction` compiles each probe and records the ones the toolchain REFUSED. A probe builds the boundary type from something that is not a literal; a compiler that rejects it is evidence the type cannot be produced another way, which name-based construction tracking can only assume. A probe that compiles means the type does not constrain what reaches it: the command exits non-zero and writes nothing. A probe the toolchain never answered on (no tool installed, no project file above the source, a command that would not start or ran out of time) is an absent answer, not a refusal: it is reported as such and nothing is signed. A probe is compiled, never run; compiling can run the project's own build scripts, so the command refuses to start beside a Mipiti key and belongs in the job that runs your tests. Use `--build-cmd '<command> {file}'` for a toolchain the built-in checks cannot drive.

`attest-allowlist-review` records the reviewed exceptions and who stands behind them at this commit. The reasons already travel inside the evidence hash; what the repository cannot carry is a signed reviewer. Every entry must name a file, a site (as `mipiti-verify sites` prints it), a callee, a reason and a reviewer.

Neither statement changes a verdict. Each replaces "taken on the author's word" with "recorded in a signed statement" in the facts a reader sees.

### `seen`: the code a model has not seen

```bash
# In CI
mipiti-verify seen --new-key                 # a fresh token key, held as a CI secret, never committed
mipiti-verify seen --all --report --fail     # every model with a component in this repository
mipiti-verify seen MODEL_ID --report         # one model

# On a developer's machine, for its coding agent
mipiti-verify seen --new-agent-key alice-laptop   # once: prints the line for .mipiti/seen-agents
mipiti-verify seen MODEL_ID --open --output json  # what CI's latest report on this branch left unseen
```

Lists, per component of the model, the code that changed since a baseline the model describes and that no review has covered. A baseline is a commit a person declared the model describes, or one a clean, signed run advanced to. CI runs the check on every run and reports what it found; a report never marks code seen. A coding agent, once its pushed commit has been reported, opens that report with `--open`, reviews each listed range at the report's commit against the model (changing the model where the code shows it wrong), and records the review through its reconcile (`code_seen`), naming the tokens `--open` gave it. A unit no standing report lists cannot be marked.

Files are cut into line chunks by their content (any language, any text), and each unit is sent as an HMAC token under CI's token key. The key is `MIPITI_SEEN_KEY` (or `--key`): a secret held in your CI's secret store alone, or a MAC key in a key service (`awskms:<key ARN>`, `gcpkms:<key version name>`, `vault-transit:<mount>/<key>`). It is never committed, never shared with a developer's machine and never passes through the platform. Without a key only the commit and per-component counts are sent, and the run cannot say which changed code is unseen.

Where each unit stands (its file and line range, never its code) is sent only encrypted to the developer machines `.mipiti/seen-agents` lists at the run's commit: one line per machine, a name and an ML-KEM-1024 public key. The list is read from the checkout, never from the platform, so the platform cannot add a key of its own. The ciphertext (AES-256-GCM, its key wrapped to each machine through ML-KEM-1024 and HKDF-SHA256) is bound to its report's model, repository, ref, commit and units, padded to a size the report's counts give, and signed with the report. `--new-agent-key` lists the machine's own key, the one `init` uses, and makes it where there is none: it is kept in the operating system's keychain, or, where there is none, in an owner-only file under the user's configuration directory (`~/.config/mipiti/seen-agent.key`). `--open` refuses a key file inside a git working tree or readable by another user. A container is given it in `MIPITI_MACHINE_KEY`. Removing a machine's line stops the reports after it from being readable by that key; a key that leaked exposes paths and line ranges of the reports it could open, never code. With no machine listed a report carries its tokens and no locations.

`--open` verifies that the report was signed by your CI, for this repository at its commit and on its branch, and is of the model, repository and branch you asked for, before it reads it; it refuses one that was not unless given `--allow-unsigned`, in which case you answer for what it lists. It sends nothing.

The check needs the commit history: a shallow checkout is deepened (commits and trees only), and one that cannot be is refused. In GitHub Actions, check out with `fetch-depth: 0`. It compares the commit, never uncommitted changes. A file listed in `.mipiti/seen-exclude`, or marked `linguist-generated` or `linguist-vendored` in `.gitattributes`, is left out once the change to those files is itself seen; an excluded file the model points at (a cited span, an assertion's path, a one-file component) is reported. With `--report` a run in CI with an identity signs its report with Sigstore; a signed run whose scope and baselines match and that finds nothing unseen advances the model's baseline to its commit. A component moved while the run was under way is not taken as read: the next run reads it.

Exits 0, or with `--fail` 1 where anything is left for a review: unseen code, no baseline, an excluded file the answers cite, or (without a key) any change. `--fail-tier high` fails only where unseen code is in a component whose objectives reach that tier; what no component holds (no baseline, a conflict, changes a run without a key cannot place) is at the model's highest tier.

## Audit Envelope Contract

What an auditor running `mipiti-verify audit <report>` actually verifies, and what each check does (or doesn't) defend against. The contract is what makes the verifier defensible without trusting the platform: every claim the audit reports is anchored in either a public-anchor cryptographic chain or an auditor-supplied pin.

### What's inside the envelope

A signed audit package (PDF or JSON) carries the following per-row evidence:

| Field | What it is | Trust source |
|-------|-----------|--------------|
| `provenance.bundle` | Sigstore bundle from the customer's CI run (Fulcio cert + DSSE signature + Rekor inclusion proof) | Public Sigstore TUF root + Rekor transparency log |
| `content_integrity.results_hash` | SHA-256 over the canonical `verification_run.results` payload | Bound to the bundle's in-toto Subject digest via `bundle_bind_hash` |
| `content_integrity.bundle_bind_hash` | Explicit hash the verifier compares to the bundle's Subject digest (no rehashing on either side) | Pinned by `bundle_bind_signature` (platform key) |
| `content_integrity.bundle_bind_signature` | Platform ECDSA signature over `bundle_bind_hash` | Platform JWKS key (verifies independently of bundle) |
| `content_integrity.signature` + `public_key_pem` | Mipiti's own signature over `results_hash` (when key_source is `platform`) | Platform key: it says the row is as Mipiti stored it, not whose run it is |
| `content_integrity.dsse_bundle` | Self-contained customer-keyed DSSE / in-toto attestation, signed offline with the customer's own ECDSA P-256 key (`--customer-key` or `--workspace-signing-key`; when key_source is `customer_dsse`) | Customer's own key, pinned out-of-band |
| `content_integrity.key_source` | One of `sigstore` / `platform` / `customer_dsse` / `workspace` / `unverifiable_orphan` / `legacy` | Tells the verifier which trust anchor to use for this row. `workspace` is a signature over the results alone, which names neither the model nor the pipeline: the audit refuses it, and the run is made again |

### Run-level provenance (`contributing_runs` + `provenance_health`)

Verification state in a report accumulates across (often partial) CI runs — each assertion's current status was earned by its most recent run. Newer envelopes disclose that history through two additive top-level keys:

- `contributing_runs` — one entry per status-determining run. Each entry carries the run's exact canonical results text (`results_canonical` — the exact bytes whose hash was signed), its own `content_integrity` block (`results_hash`, `signature`, key material), the assertion ids that run determines, and optionally a per-run Sigstore bundle (the canonical trust anchor for that run when present).
- `provenance_health`: the producer's own coverage disclosure (assertions with a run the customer's side signed vs. without one, per-run key/serialization limitations, warnings). Rendered as a panel in `--full` output; the default summary surfaces its warnings in the Caveats section and reports the agreement/disagreement outcome of the auditor-side cross-check. The per-run verification is the independent auditor-side check in both modes.

The verifier checks each run independently: SHA-256 recomputed over the exact `results_canonical` bytes against `results_hash`, the signature over the hash with the run's key (embedded PEM or JWKS lookup by fingerprint), and the per-run Sigstore bundle when present. Each run is reported as `VERIFIED`, `UNRESOLVED KEY`, `UNVERIFIABLE SERIALIZATION`, `TAMPER-MISMATCH`, `KEY NOT PINNED`, or `UNSIGNED`. `KEY NOT PINNED` is a run signed with the customer's own key and audited without `--expected-workspace-key` or `--expected-customer-key`: nothing is known to be altered, but the audit fails, since the key a package names proves nothing by itself. A run whose `content_integrity` declares `unverifiable_serialization` (signed material exists but the signed bytes can no longer be re-derived; the serialization predates canonical freezing) is a coverage limitation, reported distinctly from a hash mismatch and never treated as tampering. A genuine mismatch over present `results_canonical` fails the audit.

Where the customer's side signed a run (a Sigstore bundle, or a customer-signed statement), the model, the pipeline and the results the package shows for it are held to what that statement says, for the latest run and for each contributing one: a result changed, added, left out or moved fails the audit, whatever hashes and signatures of its own the platform made over the change. A run its statement verifies needs no signature of the platform's beside it. A `verified` package therefore shows what the customer's CI signed.

### Filed statuses

A package files each assertion under its control, assumption, functional test or model, with the status of each tier and the run each is of. Those are Mipiti's words, so the verifier holds every one to the signed runs in the package, and counts only what they show. It counts an assertion as passing when each tier filed as passing names a run whose customer-signed statement says that tier passed, for the assertion exactly as it is filed. Otherwise the assertion is:

- **Contradicted**, which fails the audit: the run it names signed another result, or a run signed no earlier says the tier failed or that the assertion was not run.
- **Not shown**: no run in the package signs the result it is filed with, or the result does not say when it was signed, was signed for another check, or judges other evidence than the first tier found. So is an assertion the latest run reports on that the package files nowhere. This fails an audit with an identity pinned and leaves any other `PARTIALLY VERIFIED`. The remedy is a CI run that signs its results.

An assertion filed as failed fails the audit, whichever run failed it. What the verifier can tell from a package is limited to the runs in it: a run left out is not named, so an assertion filed as pending because Mipiti left out its failure is reported as pending. Modelled in `formal/FiledStatuses.tla`, proved in `formal/FiledStatusesProofs.tla`.

### Group decisions and what each rests on (`objective_judgements`)

A package for a model with a behavioural model states, per control objective, how each mitigation group was decided: by a judge, by the behavioural analysis alone (`static`), or by a model check (`model_check`), each with a reading that words it as what it is (a possible threat found by analysis is never reported as a judged insufficiency). The verifier lists every decision with its source.

An analysis decision that credits with no judge rests on certificates, and the package carries each one: the obligation's module text, the invariant Apalache checked, and the Apalache release. Where its proof closed it also carries the proof: the proof text, the module text, the `tlapm` build, and each step's time limit. An objective satisfied by design (every obligation holding with no control) carries its certificates the same way. The verifier:

- checks that each certificate is bound to its own texts (the module text hashes to the module hash it names, the module it names is the module the text declares, the outcome is certified), and that each proof is of its certificate's module and invariant;
- checks that each certificate and proof is about its module and its claim, as [`design-bundle`](#design-bundle--verify-a-design-proof-bundle-and-re-check-its-proofs) does;
- re-runs Apalache's three checks on each certificate (the invariant holds initially, every step keeps it, it implies the property) and the two witnesses that they are not vacuous, from the texts in the package;
- re-runs `tlapm` on each proof, with the platform's command, every obligation of which must close.

Re-checking needs the pinned tools: Apalache 0.62.4 (`APALACHE_JAR`, or `apalache-mc` on PATH, with a Java 21 runtime) and `tlapm` 3edc73c with Z3 5.3.0 (`TLAPM`, or `tlapm` on PATH, and `z3` on PATH), or the pinned tools image through Docker (`--tools image`, or `--tools auto` to use it where the tools are not installed). A certificate or proof that does not hold up (a text that does not hash to what it names, an invariant or proof not about its module and claim, a proof of another invariant, a check Apalache refutes or that holds vacuously, a proof step that does not close) fails the audit. One that could not be re-checked here (no tool, another release, a checker error or time-out) is a caveat; `--require-recheck` makes it a failure for any decision that credits with no judge, and so does a certificate the package names but does not carry. `--no-recheck` skips the tools and keeps the binding checks. A model check's explored result is listed with what it rests on (the runner pool and the agreement of two runs): it is not a proof an auditor can check independently, and the verifier does not re-run it.

The number of assertions filed as passing that no signed run shows is compared with `provenance_health.assertions_manifest_only`. When contributing runs are embedded, the deprecated top-level `results_hash` + `signature` pair is superseded: a divergence there is rendered informationally (`NOT SCORED`) and tamper conclusions come solely from the per-run checks. For older envelopes without these keys the legacy pair stays strict, and the trust contract reports run-level provenance as `UNKNOWN`, which is no failure by itself; the assertions they file with no run are not shown.

### Evidence strength (`clause_strength`)

A package states, beside each control's sufficiency, how strongly each of its clauses is proven, on the order `none < claimed < witnessed < sound < constructed`, with the evidence each clause rests on and every fact the tier depends on: the evidence's soundness class, how it is bound to the clause, both verification tiers, whether its run was attested and its statement signed, whether its scope covers the path, and what an enumeration decided. A control is as strong as its weakest clause. The verifier recomputes every clause's tier and coverage from that evidence, and every control's from its clauses, with the platform's rules (held equal to them by a table of cases the platform decided), and fails a package whose stated strength its own record does not give. A strength stated as it was judged, for a superseded version, carries no evidence and is listed as such. Evidence that no longer passes is named beside its clause.

### Declared controls (`declared_commitments`)

A control a person declared a behavioural delta for is judged against that declaration rather than a decomposition of its text: one clause per edit, and one per thing the declaration says the text commits to that no edit states. Before such a control can read sufficient, its text is cross-checked once against the declaration for anything it commits to beyond it, and a person must dismiss every finding. The package states, per declared control, the declaration (its clauses, who declared it and when, the spans it says commit to nothing) and the cross-check with each finding and whether it was dismissed. The verifier:

- recomputes each clause's id from its words and each finding's id from its words (held equal to the platform's by a table of cases the platform produced);
- checks that a control served a verdict was declared over its text as the package states it;
- checks that a control served sufficient has a completed cross-check, no finding left undismissed, and every span said to commit to nothing still reading in its text.

A record that disagrees with itself, or with the status its control was served, fails the audit. An open finding on an insufficient control is why it reads insufficient, and is listed, not failed.

### Each check the verifier runs

| Check | Anchor | Fails when | What it defends against |
|-------|--------|-----------|------------------------|
| **Document signature** (PDF/HTML) | JWKS-published platform key (`/.well-known/jwks`) or Rekor anchor / snapshot | PDF body bytes were modified after signing | Tampering with the rendered report |
| **Post-quantum signature** (reports, manifests, runs, bundle bindings, design bundles) | The ML-DSA-87 key the JWKS or the Rekor anchors pair with the platform's ECDSA key, a key pinned with `--platform-pq-pubkey`, or the key the ECDSA-signed content names | The ECDSA key has a published companion, or the signed content names one, and the ML-DSA-87 signature is missing, by another key, or does not verify; and, by default (`--require-post-quantum`), any artifact without a verifying ML-DSA-87 signature under a key the auditor's key set holds or pairs (a key only the artifact names or carries is what an ECDSA forger could write) | A forgery needing only a break of ECDSA, and a removed ML-DSA signature passing a new artifact off as an older, classically signed one. Modelled in `formal/AuditPostQuantum.tla`, proved in `formal/AuditPostQuantumProofs.tla` |
| **Bundle signature** (Sigstore) | Fulcio root via Sigstore TUF | DSSE signature invalid or cert chain broken | Forgery of the customer-CI-side evidence |
| **Rekor inclusion proof** | Rekor public log Merkle root | Inclusion proof can't be reconstructed | Off-log signing (impersonation outside the public transparency log) |
| **Bundle bind** | `bundle_bind_hash` ↔ bundle in-toto Subject digest (compared directly, no rehashing) | Subject digest doesn't equal `bundle_bind_hash` | Bundle/envelope swap (a real bundle paired with a different envelope's content) |
| **Bundle-bind signature** | Platform JWKS key (resolved via PDF outer-sig pubkey, `--platform-pubkey`, or envelope `public_key_pem`) | Signature invalid or no key resolvable | Tampering with `bundle_bind_hash` after the platform signed it |
| **Content-integrity signature** | Platform key (envelope `public_key_pem`, or JWKS) | Signature doesn't verify | Tampering with `verification_run.results` after Mipiti stored them |
| **Shown as signed** | The customer-signed statement of each run (Sigstore bundle or customer DSSE) | The model, pipeline or a result shown for a run is not the one its statement signs | A compromised Mipiti showing a pass where the customer's CI signed a fail, or one model's run as another's |
| **Filed statuses** | The customer-signed statements of the runs in the package | A status is filed that the run it names did not sign, or that a run signed no earlier denies; or, with an identity pinned, no signed run shows a status filed as passing | A compromised Mipiti filing as passing what the customer's CI failed or never ran, or answering a failure with an earlier pass |
| **Certificate's host** (Sigstore) | The issuer and the source repository and commit in the Fulcio certificate | The CI service that issued the token does not host the repository the certificate names, or the certificate names no commit or another one than the run | Another CI service's certificate naming a repository it does not host |
| **Customer-keyed DSSE** (when key_source is `customer_dsse`) | The DSSE PAE over the customer-signed in-toto Statement, verified against the auditor-pinned customer public key (`--expected-customer-key` or `--expected-workspace-key`) | DSSE signature invalid, subject digest doesn't bind to the report content hash, or the signing key's fingerprint doesn't match the pinned key | Forgery of the customer-CI-side evidence in air-gapped / non-Sigstore CI; vendor substitution of the signing key |
| **Identity policy** (when pinned via `--expected-ci-identity`) | Auditor's out-of-band knowledge of the customer's CI workflow | Bundle's Fulcio SAN doesn't equal the pin (or issuer doesn't equal `--expected-issuer`) | Compromised-Mipiti forgery: a real bundle minted under an attacker's CI identity passes Sigstore but fails the pin |
| **Customer key pin** (when `--expected-customer-key` or `--expected-workspace-key`) | Auditor's out-of-band knowledge of the key the customer registered | A run in the package is signed by another key, or by none the auditor pinned | Forged-key attack: a run signed with an attacker-held key, or one only Mipiti vouches for |
| **Workspace post-quantum pin** (when `--expected-workspace-pq-key`) | Auditor's out-of-band knowledge of the workspace's ML-DSA-87 companion | A run in the package (keyless, customer-signed or notarized) carries no ML-DSA-87 signature by the pinned companion over its results hash (over its PAE for a DSSE bundle), or one that does not verify | A forgery needing only a break of ECDSA, keyless runs included; a removed ML-DSA-87 signature |
| **Predicate pins** (when `--expected-model-id` / `--expected-commit-sha`) | Bundle's signed in-toto predicate | Predicate fields don't equal the pins | Replay of an older verification run; cross-model substitution |

### What's signed vs. what's only present

- **Signed by Fulcio** (provable identity): bundle DSSE payload (per-tier verification statement, including assertion specs and verdicts).
- **Signed by platform JWKS key**: `bundle_bind_signature` (platform's attestation that this `bundle_bind_hash` came out of an authorized Mipiti instance).
- **Signed by the customer's own key** (`customer_dsse` rows): the same per-tier verification statement, in `content_integrity.dsse_bundle` (ECDSA P-256 over its DSSE PAE), and, where the workspace has a post-quantum companion, ML-DSA-87 by the companion over the same PAE.
- **Recorded in Rekor**: every Sigstore bundle (publicly auditable, immutable transparency log): its signature, hashes and certificate, not its payload. The certificate names the repository, workflow, ref, commit and run; see [What the public log shows](#attestation-sigstore).
- **Not signed**: the package's outer JSON metadata (`generated_at`, `model.title`, etc.) — those are unsigned and forgeable. The verifier never reads pin-relevant values from outer metadata.

### Auditor pins and what each one buys

Pins are **out-of-band knowledge** the auditor brings to the verification: they're what closes the gap between "this bundle is internally consistent" and "this bundle came from the customer's actual release process." Without pins, the verifier can confirm cryptographic integrity but not identity.

- `--expected-ci-identity '<SAN>'` — pin the workflow identity. SAN format: `https://github.com/Org/Repo/.github/workflows/<file>.yml@<git-ref>`. Source the value from the customer's release docs / security policy, never from the bundle itself.
- `--ci-identity-from-env` — auto-derive from `GITHUB_WORKFLOW_REF` when running `audit` inside CI for the same workflow that generated the report.
- `--expected-issuer` — pin the OIDC issuer. Required for self-hosted GitHub Enterprise / GitLab; auto-derived from SAN prefix for github.com / gitlab.com.
- `--expected-workspace-key '<fp>'`: pin the customer's registered ECDSA key by its fingerprint (SHA-256 hex of DER SubjectPublicKeyInfo), what `--expected-customer-key` pins by its file. Either is enough; two that name different keys are a usage error.
- `--expected-workspace-pq-key '<fp>'`: pin the fingerprint of the workspace's ML-DSA-87 companion (SHA-256 hex of the raw public key). With it, every run in the package must carry a verifying ML-DSA-87 signature by that companion over its results hash (over the PAE for a customer DSSE bundle), keyless runs included; a stripped one fails. The signature, not the package's unsigned workspace fields, is what ties a run to the pinned workspace.
- `--expected-customer-key '<path-to-pubkey.pem>'`: pin the customer's public key (PEM) for the customer-keyed offline DSSE path. The verifier requires the SHA-256 fingerprint of this key's DER SubjectPublicKeyInfo to equal the key that actually signed the bundle. Source the public key from the customer out-of-band, never from the envelope. This or `--expected-workspace-key` is required whenever the package carries a `customer_dsse` run: without the key pinned, the audit fails closed.
- `--expected-model-id`, `--expected-commit-sha`: pin predicate fields signed inside the bundle. They need `--expected-ci-identity` or the key pinned beside them, which says whose statement counts.

Once an identity is pinned, **every** run the package shows, the latest and each contributing one, must be signed by a pinned identity: a keyless run by the pinned CI identity, a run signed with the customer's key by the pinned key. A run only Mipiti vouches for fails. A package holding both kinds of run is audited with both pins.

The verifier emits a "Trust contract" summary block in every audit — immediately after the verdict in the default summary, at the end of the `--full` listing — naming which pins were enforced and which were skipped, so an auditor can see at a glance what their command actually checked.

### Failure modes (every check fails closed)

The verifier exits non-zero on any of:

- Cryptographic check fails (bundle signature, Rekor proof, bundle-bind, content-integrity sig).
- Identity pin set but bundle's SAN/issuer doesn't match.
- An identity pinned and a run in the package, latest or contributing, signed by no pinned one.
- A run's model, pipeline or results shown otherwise than its statement signs them.
- An assertion filed as failed, or with a status a signed run in the package contradicts.
- An identity pinned and an assertion filed as passing that no signed run in the package shows.
- A certificate whose issuer does not host the repository it names, or that names no commit.
- A run signed over its results alone (`key_source` `workspace`).
- Predicate pin set but the bundle's predicate field doesn't match.
- Bundle-bind signature present but no platform key resolvable (would be silent skip otherwise).
- Document signature on the PDF/HTML body is missing or invalid.
- Pinning flags supplied to a format that can't honour them (e.g. identity pins on an HTML report — fails-closed instead of silently dropping the pin).
- A certificate or proof an analysis decision carries does not hold up: its texts do not hash to what it names, a proof is not of its certificate's invariant, Apalache refutes a check, or a proof step does not close. Under `--require-recheck`, also any certificate or proof a no-judge decision credits on that was not re-checked here or is not carried.
- A clause or control's stated evidence strength is not what its own evidence gives.
- A declared control's record disagrees with itself (a clause or finding whose id its words do not give, a declaration over another text than the one served a verdict), or its control is served sufficient with the cross-check missing, a finding no person dismissed, or a span said to commit to nothing that no longer reads.

There is no `--allow-unsigned`, no soft-fail, and no fallback that treats a missing signature as "good." When the auditor needs to enforce attestation on the producer side too (CI runner), use `--require-attestation` on `mipiti-verify run` to make missing/failed signing a non-zero exit.

### Independent re-verification

Every published audit can be re-checked offline using only:

- The Sigstore TUF root (cacheable; pinnable via `--sigstore-trust-config <path>`).
- The Mipiti instance's JWKS (`/.well-known/jwks`; pinnable via `--platform-pubkey <pem>` for fully offline runs, with `--platform-pq-pubkey <key>` for its ML-DSA-87 companion).
- The customer's CI workflow identity (auditor's out-of-band knowledge).
- For runs signed with the customer's own key: that key, pinned out-of-band by the auditor as a file (`--expected-customer-key`) or a fingerprint (`--expected-workspace-key`).
- For the certificates and proofs of analysis decisions: Apalache 0.62.4 (on Java 21) and `tlapm` 3edc73c with Z3 5.3.0, installed or in the pinned tools image, run on the texts the package carries.

No live Mipiti API access is required at audit time. The verifier produces the same verdict on the same input regardless of network reachability to api.mipiti.io.

### Customer-keyed offline signing (air-gapped / non-Sigstore CI)

Sigstore signing needs a Fulcio-trusted OIDC token and reachability to public Sigstore infrastructure at sign time. CI that structurally cannot do this — Jenkins, self-managed or older GitLab, Buildkite/CircleCI without OIDC, regulated/air-gapped networks — can instead sign with a **customer-controlled key**, fully offline, and have the result remain independently verifiable in the standard DSSE / in-toto format.

**Producer side (`mipiti-verify run`).** Generate an ECDSA P-256 keypair, keep the private half local, and register the public half on the Mipiti workspace. Then:

```bash
mipiti-verify run tm-abc123 \
  --api-key "$MIPITI_API_KEY" \
  --customer-key ./customer-signing-key.pem \
  --customer-key-passphrase "$KEY_PASSPHRASE"   # omit for an unencrypted key
```

`--customer-key` (env: `MIPITI_CUSTOMER_SIGNING_KEY`; passphrase env: `MIPITI_CUSTOMER_SIGNING_KEY_PASSPHRASE`) builds a standard in-toto Statement (same shape as the Sigstore path: assertion specs + verdicts in the predicate), computes the DSSE Pre-Authentication Encoding, and signs it with the customer's key. No Fulcio, no Rekor, no network at sign time. When supplied, this path is preferred over Sigstore. `--workspace-signing-key` (env: `MIPITI_WORKSPACE_SIGNING_KEY`) signs the same statement in the same form with the same registered key, and is used only where there is no OIDC token, or with `--signing-prefer workspace`. Combine with `--require-attestation` to fail the run if signing did not occur.

**Auditor side (`mipiti-verify audit`).** Obtain the customer's public key out-of-band (release docs / security policy) and pin it:

```bash
mipiti-verify audit report.json \
  --expected-customer-key ./customer-public-key.pem \
  --expected-model-id tm-abc123        # optional predicate pins, now meaningful
```

The verifier reconstructs the DSSE PAE from the embedded payload, checks the signature, requires the SHA-256 fingerprint of the pinned key's DER SubjectPublicKeyInfo to equal the key that actually signed the bundle (the vendor-independence gate: a swapped key fails here), and binds the Statement subject digest to the report's content hash. Entirely offline. If the package carries a `customer_dsse` envelope and neither `--expected-customer-key` nor `--expected-workspace-key` is supplied, the audit fails closed and says so: the embedded PEM is never silently trusted.

For this path the vendor-independence property holds without caveat: the auditor verifies the chain from the envelope bytes plus a fingerprint pinned **from the customer**. Mipiti is pure transport — it holds no customer private key and cannot substitute the key without failing the fingerprint gate. Revocation is out-of-band (the customer tells auditors to stop trusting a fingerprint), the same as any pinned key.

### A post-quantum companion for the workspace key

A workspace can register an ML-DSA-87 (FIPS 204) companion beside its ECDSA key. Generate one and register its public half on the workspace:

```bash
openssl genpkey -algorithm ML-DSA-87 -out workspace-pq.pem
openssl pkey -in workspace-pq.pem -pubout -out workspace-pq.pub.pem
```

Pass the private half with `--workspace-pq-signing-key` (env: `MIPITI_WORKSPACE_PQ_SIGNING_KEY`; action input `workspace-pq-signing-key`): the PEM file's path, or the PEM text itself (see "A private key held as a CI secret"). Every submission then also carries an ML-DSA-87 signature by the companion: over the DSSE PAE for a run signed with the workspace's or the customer's key, and over the run's results-hash string (`sha256:<hex>` of the rows as submitted) for a keyless (Sigstore) run. Once a workspace registers a companion, it accepts **every** run only with that signature, keyless runs included, so a break of ECDSA alone forges no run's contents. The companion accompanies an attestation and is never one by itself: with no workspace key, customer key or OIDC token, `mipiti-verify run` refuses it.

Sigstore still proves the CI identity of a keyless run, and that proof is classical: the public Sigstore instance certifies ECDSA P-256 keys only (its ML-DSA support is still experimental). The companion is what makes the run's contents survive a break of ECDSA.

An auditor pins the companion with `--expected-workspace-pq-key`: every run in the package must then carry its signature, whatever else signed it. The signature is what ties a run to the pinned workspace; the package's own workspace fields are unsigned and never read for it. Pin it for runs made after the companion was registered.

#### Holding the companion in a key service

So that CI holds no post-quantum key material, the companion can be a key held in a service that signs with ML-DSA-87 and never releases the key. Pass a URI in place of the PEM path:

| Service | `--workspace-pq-signing-key` | Key | Install |
|---|---|---|---|
| AWS KMS | `awskms:<key ARN>` | key spec `ML_DSA_87`, usage `SIGN_VERIFY` | `mipiti-verify[aws]` |
| Google Cloud KMS | `gcpkms:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<n>` | algorithm `PQ_SIGN_ML_DSA_87_EXTERNAL_MU` (any message length) or `PQ_SIGN_ML_DSA_87` (messages up to 64 KiB) | `mipiti-verify[gcp]`, or an access token in `GOOGLE_OAUTH_ACCESS_TOKEN` |
| HashiCorp Vault Enterprise, transit | `vault-transit:<mount>/<key>` | type `ml-dsa`, `parameter_set` `87` (ML-DSA keys in transit are an Enterprise feature) | nothing extra |
| OpenBao, transit | `vault-transit:<mount>/<key>` | type `mldsa-87` | nothing extra |

The action image includes every extra. Before signing anything, mipiti-verify checks the key is ML-DSA-87 (another algorithm or parameter set is refused), and it verifies each signature the service returns against the key's public half over the very message before using it. Register the key's public half on the workspace: `aws kms get-public-key --key-id <ARN>`, `gcloud kms keys versions get-public-key <n> ... --public-key-format=nist-pqc`, or the `public_key` of the transit key's latest version.

Azure Key Vault and Managed HSM offer no ML-DSA keys yet, so they cannot hold the companion; use a PEM key held as a CI secret there (see "A private key held as a CI secret"), or one of the services above.

**AWS KMS.** Each signature is `kms:Sign` with `MessageType=EXTERNAL_MU` over the message's FIPS 204 `mu`, so any message length is signed. Credentials come from the AWS SDK's default chain. In GitHub Actions, assume a role through the job's OIDC token, a role whose trust policy admits only your repository (and, better, one environment of it), with a policy allowing only `kms:Sign`, `kms:GetPublicKey` and `kms:DescribeKey` on that key. Setting it up once, with the AWS CLI (replace `<region>`, `<account>`, `<owner>/<repo>` and `<environment>`):

1. Create the key, in a region whose KMS offers ML-DSA, and give it an alias:

   ```bash
   aws kms create-key --region <region> --key-spec ML_DSA_87 --key-usage SIGN_VERIFY \
     --description "Mipiti post-quantum companion" --query KeyMetadata.Arn --output text
   aws kms create-alias --region <region> --alias-name alias/mipiti-pq \
     --target-key-id <key ARN printed above>
   ```

2. Make sure the account trusts GitHub's OIDC issuer. `aws iam list-open-id-connect-providers` lists an ARN ending `token.actions.githubusercontent.com` where it already does, and `aws iam get-open-id-connect-provider --open-id-connect-provider-arn <that ARN>` should list `sts.amazonaws.com` as a client ID. Where it is missing:

   ```bash
   aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com \
     --client-id-list sts.amazonaws.com
   ```

3. Create the role the workflow assumes, admitting only jobs of your repository that run in one GitHub environment:

   ```bash
   cat > trust.json <<'EOF'
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": {"Federated": "arn:aws:iam::<account>:oidc-provider/token.actions.githubusercontent.com"},
       "Action": "sts:AssumeRoleWithWebIdentity",
       "Condition": {
         "StringEquals": {
           "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
           "token.actions.githubusercontent.com:sub": "repo:<owner>/<repo>:environment:<environment>"
         }
       }
     }]
   }
   EOF
   aws iam create-role --role-name mipiti-pq-signer --assume-role-policy-document file://trust.json \
     --query Role.Arn --output text
   ```

   A job that names a GitHub environment presents `repo:<owner>/<repo>:environment:<environment>` as its subject, whatever branch it runs on; to admit several repositories or environments, list each subject in an array.

4. Let the role sign with this key and nothing else:

   ```bash
   cat > sign.json <<'EOF'
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": ["kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"],
       "Resource": "<key ARN>"
     }]
   }
   EOF
   aws iam put-role-policy --role-name mipiti-pq-signer --policy-name mipiti-pq-sign \
     --policy-document file://sign.json
   ```

5. Export the public key as PEM:

   ```bash
   aws kms get-public-key --region <region> --key-id alias/mipiti-pq \
     --query PublicKey --output text | base64 -d > pq-public.der
   openssl pkey -pubin -inform DER -in pq-public.der -out pq-public.pem
   ```

6. Register `pq-public.pem` on the workspace (in Mipiti: Settings > Workspaces > Security, **Register Post-Quantum Key**). Do this when the workflow below is ready to sign: from then on the workspace accepts only runs carrying the companion's signature, and a workspace with no companion registered refuses a run that carries one. One key may be registered on several workspaces.

7. In the workflow, assume the role and name the key:

```yaml
jobs:
  verify:
    runs-on: ubuntu-latest
    environment: verify
    permissions:
      contents: read
      id-token: write   # Sigstore keyless signing, and the AWS role
    steps:
      - uses: actions/checkout@<pinned-sha> # vX.Y.Z
      - uses: aws-actions/configure-aws-credentials@<pinned-sha> # vX.Y.Z
        with:
          role-to-assume: arn:aws:iam::<account>:role/<companion-signer>
          aws-region: <region>
      - uses: Mipiti/mipiti-verify@<pinned-sha> # vX.Y.Z
        with:
          api-key: ${{ secrets.MIPITI_API_KEY }}
          ci-key: ${{ secrets.MIPITI_CI_KEY }}
          workspace-pq-signing-key: awskms:arn:aws:kms:<region>:<account>:key/<key-id>
```

**Google Cloud KMS.** An external-mu key version is sent the message's `mu` (`digest.externalMu`); a pure one is sent the message itself, up to Cloud KMS's 64 KiB limit, so prefer the external-mu variant. The public key is read in `NIST_PQC` format. Credentials are an access token in `GOOGLE_OAUTH_ACCESS_TOKEN`, else Application Default Credentials. In GitHub Actions, authenticate through Workload Identity Federation as a service account granted only `cloudkms.cryptoKeyVersions.useToSign` and `cloudkms.cryptoKeyVersions.viewPublicKey` on that key, and pass the action the access token: the action runs in a container, which does not see the credentials file `google-github-actions/auth` writes on the runner.

```yaml
    steps:
      - uses: actions/checkout@<pinned-sha> # vX.Y.Z
      - id: gcp
        uses: google-github-actions/auth@<pinned-sha> # vX.Y.Z
        with:
          workload_identity_provider: projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>
          service_account: <companion-signer>@<project>.iam.gserviceaccount.com
          token_format: access_token
      - uses: Mipiti/mipiti-verify@<pinned-sha> # vX.Y.Z
        env:
          GOOGLE_OAUTH_ACCESS_TOKEN: ${{ steps.gcp.outputs.access_token }}
        with:
          api-key: ${{ secrets.MIPITI_API_KEY }}
          ci-key: ${{ secrets.MIPITI_CI_KEY }}
          workspace-pq-signing-key: gcpkms:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/1
```

**Vault or OpenBao transit.** The message is signed as it is (pure ML-DSA-87) by the key's latest version, at `VAULT_ADDR` (`VAULT_NAMESPACE` is sent where set). The token is `VAULT_TOKEN` where set, else a JWT login at `auth/<VAULT_AUTH_PATH, default jwt>/login` with `VAULT_ROLE` and a JWT from `VAULT_JWT`, or the CI's own OIDC token minted for audience `VAULT_JWT_AUDIENCE`. The token's policy needs only `read` on `<mount>/keys/<key>` and `update` on `<mount>/sign/<key>`:

```yaml
      - uses: Mipiti/mipiti-verify@<pinned-sha> # vX.Y.Z
        env:
          VAULT_ADDR: https://vault.example.com
          VAULT_ROLE: mipiti-verify          # a jwt role bound to this repository
          VAULT_JWT_AUDIENCE: https://vault.example.com
        with:
          api-key: ${{ secrets.MIPITI_API_KEY }}
          ci-key: ${{ secrets.MIPITI_CI_KEY }}
          workspace-pq-signing-key: vault-transit:transit/mipiti-companion
```

#### A private key held as a CI secret

Every private-key option takes the PEM text itself as well as a file's path: `--workspace-signing-key`, `--customer-key`, `--workspace-pq-signing-key`, `--signing-key`, their environment variables, and the action inputs `workspace-signing-key`, `workspace-pq-signing-key` and `attestation-signing-key`. A value beginning `-----BEGIN` is the key; anything else is a path (or, for the companion, a key-service URI). So a key stored as a CI secret is passed as the secret holds it, with no step writing it to disk:

```yaml
      - uses: Mipiti/mipiti-verify@<pinned-sha> # vX.Y.Z
        with:
          api-key: ${{ secrets.MIPITI_API_KEY }}
          ci-key: ${{ secrets.MIPITI_CI_KEY }}
          workspace-pq-signing-key: ${{ secrets.MIPITI_PQ_KEY }}   # the PEM text of pq-private.pem
```

The text is read in memory and written nowhere, and an error names it as given inline without quoting it. The action hands a key input to mipiti-verify in its environment, never on the command line. Store the PEM exactly as `openssl` wrote it, line breaks included. Outside the action, prefer the environment variable to the option for PEM text, since a command-line argument is visible to anything that lists processes.

A key service keeps the key out of CI altogether; a secret puts it in every job that can read the secret.

## API Key Scopes

| Prefix | Scope | Use |
|--------|-------|-----|
| `mk_` | Developer | Local development. Runs assertions but does not submit results. |
| `mv_` | Verifier | CI pipelines. Runs assertions and submits results to update verification status. |

Developer keys skip result submission automatically — no `--dry-run` needed.

## Key Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--reverify / --no-reverify` | `--reverify` | Re-verify all assertions, not just pending. Catches regressions. |
| `--changed-files FILE` | none | Only verify assertions referencing listed files. Use `git diff --name-only HEAD~1 > changed.txt`. Test-backed assertions are always verified regardless. |
| `--test-file-pattern REGEX` | none | Additional repository-relative paths to treat as test files (on top of the layout heuristic), for repositories whose tests live outside the conventional layouts. |
| `--component ID` | none | Only verify assertions for controls scoped to this component. Use when a model spans multiple repos. Their paths are taken from `--project-root` all the same. |
| `--concurrency N` | 1 | Max concurrent Tier 2 LLM calls. |
| `--scope-max-files N` | 5000 | The most files one assertion's `scope` may hold (or `MIPITI_SCOPE_MAX_FILES`). This and the next two are also taken by `check` and `verify`; see [Sound witnesses](#sound-witnesses-sink_default_deny-typed_boundary). |
| `--scope-max-file-mib N` | 2 | The largest file a `scope` may hold, in MiB (or `MIPITI_SCOPE_MAX_FILE_MIB`). |
| `--scope-max-total-mib N` | 32 | The most source one assertion's `scope` may hold in all, in MiB (or `MIPITI_SCOPE_MAX_TOTAL_MIB`). |
| `--dry-run` | off | Run verifiers but don't submit results. |
| `--output` | `text` | Output format: `text`, `json`, or `github` (GitHub Actions annotations). |
| `--tier2-provider` | none | AI provider: `openai`, `anthropic`, or `ollama`. Omit for Tier 1 only. |
| `--tier2-model` | per provider | Model name. Defaults: `gpt-6-luna` (openai), `claude-sonnet-5-5` (anthropic), `llama3.1` (ollama). A stored verdict is re-judged when the model changes, the default included, and when it is not one your own CI reached. |
| `--verbose` | off | Show per-assertion detail. |
| `--repo` | auto-detected | Repository name for multi-repo setups. Auto-detected from `GITHUB_REPOSITORY` or git remote. |

## GitHub Action

```yaml
permissions:
  id-token: write    # required: mints the OIDC token used for Sigstore signing
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          fetch-depth: 0   # the seen check compares with the model's baselines

      # Your tests, run by you. Write a JUnit report so the result can be
      # recorded as evidence; verification reads it and runs nothing itself.
      - run: pytest --junitxml=report.xml

      - uses: Mipiti/mipiti-verify@dcf4d91f276f130a7a75f99f36025ee063d4b142 # v0.68.0
        with:
          # Required
          api-key: ${{ secrets.MIPITI_API_KEY }}
          ci-key: ${{ secrets.MIPITI_CI_KEY }}

          # The key the code a model has not seen is reported under, so the
          # run can say which changed code no review covers. Held as a CI
          # secret (mipiti-verify seen --new-key) or a key service's MAC key,
          # by CI alone. Where the code stands is sent encrypted to the
          # machines .mipiti/seen-agents lists.
          seen-key: ${{ secrets.MIPITI_SEEN_KEY }}

          # Needed for test_attested assertions. Points at the report the step
          # above wrote; the action records a signed attestation from it before
          # verifying. Space-separate several paths for more than one suite.
          # Signed keylessly through Sigstore using the run's OIDC token — no
          # secret to create or rotate. Only CI without a workload identity
          # needs attestation-signing-key.
          junit-report: report.xml

          # Dependence and reach run tests, so the action does not run them:
          # run them with the CLI in a step (or job) holding no Mipiti or
          # provider key, and this step reads their attestations. See
          # "Dependence and reach in a job of their own".

          # Optional, for assertions that require the run to have used a
          # particular configuration. A suite can pass with the control it
          # exercises switched off, and a file in the repository shows what is
          # declared, not what the run had. Only these names are recorded, and
          # a name that looks like a credential is refused.
          attestation-env: FEATURE_AUTH ENFORCE_TLS

          # Model selection (one of these)
          all: true                    # Verify all models in the workspace
          # model-id: "tm-abc123"     # Or verify a specific model

          # Tier 2 semantic verification (omit for Tier 1 only)
          tier2-provider: openai       # openai, anthropic, or ollama
          tier2-model: gpt-6-luna      # or omit for the provider's default
          tier2-api-key: ${{ secrets.OPENAI_API_KEY }}

          # Optional
          # reverify: true             # Re-verify all assertions, not just pending (default: true)
          # dry-run: false             # Run without submitting results (default: false)
          # concurrency: 1             # Max concurrent Tier 2 LLM calls (default: 1)
          # project-root: "."          # Project root directory (default: ".")
          # base-url: "https://api.mipiti.io"  # API base URL (default: https://api.mipiti.io)
          # sigstore-tuf-url: "..."    # Private Sigstore deployment (default: public sigstore.dev)
```

All assertions are re-verified by default. Use `reverify: false` to only check new assertions (reduces Tier 2 API costs on PRs). Omitting `tier2-provider` runs Tier 1 only — controls won't reach "verified" status without Tier 2, and in `github` output the run fails on each assertion Tier 2 skipped for that reason. A Tier 2 verdict the judge reached without deciding (its judgments split, or each declined) is reported as undecided: it credits nothing, is kept while the evidence is unchanged, raises a warning rather than failing the run, and `--rejudge <assertion id>` asks again.

### Requiring an attestation (recommended)

When the job has no OIDC token (no `id-token: write`) and no `workspace-signing-key`, the action still submits results, unsigned, and emits a `::warning::` annotation saying so. For a CI gate whose results are meant to be audited, set `require-attestation: true` so a run that cannot produce an attestation fails instead of submitting one the audit side cannot pin to a signing identity:

```yaml
permissions:
  id-token: write
  contents: read

steps:
  - uses: Mipiti/mipiti-verify@<pinned-sha> # vX.Y.Z
    with:
      api-key: ${{ secrets.MIPITI_API_KEY }}
      ci-key: ${{ secrets.MIPITI_CI_KEY }}
      all: true
      require-attestation: true
```

The default stays `false` so existing workflows on runners without workload identity keep working; the annotation is the signal to either grant the permission, configure a key, or opt into failing closed.

### Attestation (Sigstore)

`mipiti-verify` signs every submitted result set with [Sigstore](https://sigstore.dev): the runner's short-lived OIDC token is exchanged at Fulcio for a signing certificate, the verified content hash is signed, and the entry is recorded in Rekor (the public transparency log). Mipiti's backend receives only the resulting bundle — **the raw OIDC token never leaves CI**.

**What the public log shows.** Rekor is public, and an entry is never removed. Every keyless signature adds one: each verification run's, and each attestation's that an `attest-*` command signs. An entry holds the signature, the SHA-256 of the signed envelope and of its payload, and the signing certificate. The payload itself (assertions, verdicts, test names, files) is not in it. The certificate is, and on GitHub Actions it names the repository and its owner (with their numeric ids), the repository's visibility (`private` included), the workflow file, the workflow's name and the ref it ran from (a branch or tag name), the commit, the event that started the run, the run's URL, and whether the runner was GitHub-hosted; the entry records when it was made. So signing keylessly from a private repository publishes its name, the names of the branches it is verified from, and when its CI ran. Where that is not acceptable, sign with keys, and nothing reaches Rekor:

- the run: `--customer-key` (env `MIPITI_CUSTOMER_SIGNING_KEY`), or the action's `workspace-signing-key` with `signing-prefer: workspace`;
- the attestations: `--signing-key` (env `MIPITI_ATTESTATION_KEY`; action input `attestation-signing-key`), in a job **without** `id-token: write`, since an `attest-*` command signs keylessly wherever it can obtain a token. The verify step names the key's public half in `MIPITI_ATTESTATION_PUBLIC_KEY` (the PEM text or a file's path), the key an ECDSA-signed attestation must verify against; the key an attestation carries is never used.

What that costs: a key is a secret its job holds, where keyless signing holds none, and a key in the job that runs your tests is readable by them. An auditor pins the key's fingerprint where they would pin the CI identity.

**Offline verification**. The bundle is self-contained: it carries the signing certificate, signature, Rekor inclusion proof, and signed Merkle tree checkpoint. An auditor can re-verify the bundle **without contacting Rekor or Mipiti** — they need only the Sigstore trust root (Fulcio CA chain + Rekor public key + CT log keys). The [`sigstore`](https://pypi.org/project/sigstore/) client fetches the trust root from TUF on first use and caches it; the TUF timestamp expires in ~1 week, so repeat verifications on the same workstation are network-free until then. For fully air-gapped review, pin a trust root snapshot and pass it to `mipiti-verify audit --sigstore-trust-config <path>`.

**What the attestation carries**. The signed in-toto predicate holds `model_id`, `tier`, `content_hash`, `pipeline` metadata, and a compressed `{assertions, results}` payload. `assertions` carries each assertion's verified content (`id`, `type`, `params`, `description`; the fields bound by `content_hash`), its binding (`control_id` / `assumption_id` / `functional_test_id` / `node_id`, `repo`), and provenance (`origin`, `inherited_from_model_id`, `created_by`, `created_at`). `results` carries this run's verdicts. The platform's stored verdict state from earlier runs is not part of the attestation. Verifiers bind on `content_hash` (the Subject digest) and the predicate pins; the payload arrays are evidence for a reader of the bundle, not an input to any signature check.

**Network dependencies at CI-time**. Signing requires outbound access to `fulcio.sigstore.dev` (certificate issuance), `rekor.sigstore.dev` (transparency log), and `tuf-repo-cdn.sigstore.dev` (trust root). Each CI job starts from a cold TUF cache, so expect ~1–3s of trust-root fetch on every run. To eliminate the TUF fetch entirely — e.g. for air-gapped CI — download a Sigstore `ClientTrustConfig` JSON out-of-band and pass it via `sigstore-trust-config`. Private Sigstore deployments can redirect the whole stack via `sigstore-tuf-url`.

Private or air-gapped deployments can also redirect signing itself at their own Sigstore instance via `sigstore-tuf-url` on the `run` command.

Reading code uses no network: the parsers are in the action's image, and a run of an installed package reads them from where [`parsers install`](#parsers) put them.

### Test-result attestations (`test_attested`)

A `test_attested` assertion is checked against a statement your CI signed about a test run your own workflow performed. `mipiti-verify attest-tests --junit <report>` (or the action's `junit-report` input) turns a JUnit report into an in-toto Statement with `predicateType` `https://mipiti.io/attestations/test-result/v1`, signs it, and writes it to `.mipiti/attestations/` in the checkout (or to the directory `MIPITI_ATTESTATION_DIR` names; the action sets that itself when the checkout is not writable by the container's user). Verification reads it and executes nothing.

**Predicate schema.** Published at [`schemas/test-result-v1.schema.json`](schemas/test-result-v1.schema.json). Any producer that emits a conforming statement, signed under an identity the verifier is pinned to, is accepted; the CLI is one producer, not the interface. The load-bearing fields are `commit` (must equal the commit under verification), `totals` and `selected.matched_count` (a run that selected nothing or in which nothing passed is refused), and `tests[]` with a per-test `status` (the named test must itself be `passed`; a skip is not evidence). `environment` records only the variables nominated with `attestation-env`, and an assertion's `env` param requires their values.

**Signing identity and what reaches the platform.** The attestation is signed the same way the verification run is: keylessly through Sigstore under the CI workload identity (`ci_oidc`) where one exists, with a customer-held ECDSA key (`customer_key`) where none does, and `unsigned` only where neither could apply. Each `test_attested` result submitted to the platform carries that class in a `provenance` field, so the audit envelope and the platform's sufficiency inputs can weigh a workflow-signed pass against a self-declared one as data rather than by reading prose.

**Tests and verification in separate jobs.** `.mipiti/attestations/` lives in the runner's working tree, not in the repository. If your tests run in one job and verification in another, upload that directory as a workflow artifact from the test job and download it before the verify step. This is sound because freshness is not the guard, the commit binding is: an attestation names the commit its run covered, so a file from an older run names an older commit and is refused, and a file that names the current commit could only have been produced by a run against that tree. No file committed into the repository can name its own commit, since the commit hash covers the file. What an attestation cannot say is whether something outside the tree, such as a live service, changed between the run and the read; `attested_at` and `ci.run_url` are recorded for exactly that reader.

**GitLab.** Keyless signing uses the `id_tokens` job keyword; expose the token as `SIGSTORE_ID_TOKEN` with audience `sigstore`. The retired `CI_JOB_JWT_V2` is still honoured.

**What the attestation now carries.** Beyond the run's outcome, each recorded test is bound to its content and, optionally, to what it did:

- *Definition.* `attest-tests` locates each test in the checkout (pytest `classname` → module → file, or the JUnit `file` attribute for other runners) and records `file` and `definition_sha256`, a hash over the definition block from its decorators to the end of its body, whitespace-normalised. A parametrized id (`test_x[case-1]`) resolves to the function; a method's hash covers the method. Each entry says what the hash covers (`definition_scope`: `symbol`, `block` or `file`) and what isolated it (`parser`); see [Languages](#languages) for how each language is cut and what the fallback can and cannot tell apart. A test that cannot be located carries neither field. The `test_attested` result reports the hash as `evidence_hash`, so a tier-2 acceptance is bound to the definition it was given, and a changed definition is re-judged rather than carried forward.
- *Reach.* `attest-tests --coverage <report>` reads a coverage report (coverage.py JSON, LCOV, Cobertura XML, JaCoCo XML, or a directory of one report per test; see [Languages](#languages)) and records, per test, `reached: [{file, lines}]` when the report attributes lines to that test, or `suite_reached` when it only says what the whole run executed. When the assertion names a `mechanism`, the result reports `reached: true|false`: whether the test executed a line of that mechanism's definition. An empty `reached` is a fact (the run had coverage and the test touched nothing); `suite_reached` and a run without `--coverage` leave it unknown.
- *Dependence.* `mipiti-verify attest-dependence` runs each `(test, mechanism)` pair once with the mechanism disabled and signs the outcome into a second attestation with `predicate.kind = "dependence"`. The result reports `depends: true|false`: a test that fails without the mechanism depends on it; one that still passes does not. **This command runs tests.** It is opt-in and lives with your tests, next to `attest-tests`, in a step holding no Mipiti or provider key (see [Dependence and reach in a job of their own](#dependence-and-reach-in-a-job-of-their-own)); `run` still executes nothing. Pairs come from `--pair <test>=<file>::<symbol>` (repeatable) or `--pairs-from <file>` (every approved `test_attested` assertion of a model that names a `mechanism`, as `mipiti-verify fetch-pairs <id>` wrote them in a job of its own). How the mechanism is disabled depends on the runner (see [Runners](#runners)): a pytest plugin stubs a Python symbol at import time (the module is imported at pytest configuration time, so nominate mechanisms in modules that are safe to import); jest, vitest and mocha load a setup file that mocks the module and replaces the export with a function that throws; every other language has the definition's body replaced in the source by one that aborts, compile-checked first and restored byte-for-byte afterwards. The fact is defined identically everywhere: the test's outcome is anything but `passed` with the mechanism disabled *and* the mutated tree compiled. A mutated tree that does not compile, a file with uncommitted changes, a runner that selected no test, or a mechanism that cannot be disabled records `status: error` with a `reason`, which the verifier reads as unknown, never as an outcome. Two clocks bound the command: `--timeout` per pair (default 300s) and `--total-timeout` for the whole run (default 1800s, also `MIPITI_DEPENDENCE_TOTAL_TIMEOUT`). A pair that would start after the total budget is spent is recorded as not run (`status: error` with a `reason`), so the attestation still names every requested pair.
- *Reach, per test, for any runner.* `mipiti-verify attest-reach` runs each nominated test **alone** under the language's coverage tool through the same runner adapter and signs the lines it executed in the mechanism's file into a third attestation with `predicate.kind = "reach"`, in the same per-test `reached: [{file, lines}]` shape `attest-tests --coverage` records. Running one test at a time is what makes it a claim about that test rather than the suite, which is why an aggregate report never yields `reached` on its own. Only the mechanism's file is recorded. Same pair sources, same two clocks, same signing as `attest-dependence`; a runner whose coverage tool is missing or produced no report records `status: error` with the `reason`. **Per-test reach requires running a test alone.** For a harness that cannot, `attest-reach --suite-cmd "<command>" --coverage-file <report>` runs the suite once under coverage and records, per nominated test, what the *suite* reached in its mechanism's file as `suite_reached`, with `predicate.reach_scope = "suite"`. That is information, not the fact: per-test reach is undefined for such a harness, so a suite-scope record never yields `reached`; the verifier reports `reached mechanism: unknown (suite-level coverage only)`. `attest-reach` without `--suite-cmd` (per test, through the adapter or `--run-cmd` with `{test}`) is what establishes the fact.

**The `mechanism` param.** A `test_attested` assertion may name the mechanism the test is meant to exercise as `mechanism: "<file>::<symbol>"` (`Class.method` for a method; `<kind>:<name>` to name the kind outright, e.g. `rtl/alu.sv::module:alu` or `rtl/fsm.sv::always:seq_logic`). It is what reach and dependence are computed against, and what the tier-2 reviewer is shown next to the test.

#### Languages

The proofs are language-agnostic; only one question is language-specific: which lines make up the definition of `(file, kind, name)`. It is answered by a parser where one exists and by a sound fallback otherwise, and every attestation entry says which (`parser`) and how exactly (`definition_scope`).

| Language | Parser | Kinds |
|---|---|---|
| Python | `ast` (always) | `function`, `class`, `Class.method` |
| JavaScript, TypeScript, Go, Rust, Java, Kotlin, C, C++, C#, Ruby, PHP, Swift | tree-sitter, from the optional extra `mipiti-verify[ast]` | `function`, `method`, `class` (struct / interface / trait / impl / enum), `Class.method` |
| Verilog / SystemVerilog (`.v`, `.vh`, `.sv`, `.svh`) | tree-sitter (same extra) | `module`, `interface`, `package`, `program`, `function`, `task`, `class`, `Class.method`, labelled `always` / `initial` (`begin : label`), `property`, `sequence`, labelled `assert` / `assume` / `cover` |
| VHDL (`.vhd`, `.vhdl`) | tree-sitter (same extra) | `entity`, `architecture`, `package`, labelled `process`, `function`, `procedure` |
| HDL without the extra | keyword-pair scanner: `module … endmodule`, `function … endfunction`, `task … endtask`, `class … endclass`, `property … endproperty`, `sequence … endsequence`, `begin … end` (nested), `label: always …` / `always … begin : label`, `label: assert …;`, `entity … end`, `architecture … end`, `label: process … end process`, `function … end`; comments and strings skipped | the same HDL kinds |
| Anything else, or no extra installed | a `{ … }` block with nesting, else an indentation block, starting at the first line that looks like the definition | `function`, `class`, `Class.method` |

In an HDL, `function` means any subprogram (a task or procedure too), since a test is nominated by name rather than by the keyword that declared it; `task` and `procedure` are strict. `definition_scope` is `symbol` when a parser or the keyword scanner isolated exactly the named definition (a `Class.method` name resolves inside its class); `block` when the line heuristic cut a block starting at the first match of the name, which cannot tell two same-named definitions apart, so a method name duplicated across classes in one file resolves to the first; `file` when nothing could be isolated and the hash covers the whole file. Every scope is sound for the pin: any change to the hashed text, or a move of the name, changes the hash. `parser` is `ast`, `tree-sitter`, `keyword` or `lines` (absent for `file`). Where the extra or its parsers are not installed (see [Parsers](#parsers)) the fallbacks apply and the attestation records that.

Coverage formats accepted by `--coverage`: coverage.py JSON (`coverage json`; with `--show-contexts` lines are attributed to tests), LCOV (`.info` / `.lcov`, including what `verilator_coverage --write-info` writes), Cobertura XML and JaCoCo XML. The format is detected from the content. Reach is a claim about one test, so only a report that attributes lines to a test yields `reached`; an aggregate report is recorded as `suite_reached` (informational) and reach stays unknown. To attest reach in a language whose coverage tool has no per-test contexts, run each nominated test alone and write its report into one directory as `<test id>.<ext>` with `::` spelled `__` (for example `tests.test_guard__test_a.info`, or `test_a.info`); pass that directory to `--coverage` and each file is read as that test's own run.

**Tier 2 reads the closure.** For a `test_attested` review the reviewer is handed the test's definition from the checkout, the named mechanism's definition, and a facts block (definition hash match, reached, fails without). The criterion is YES only if the test as shown exercises the mechanism and asserts the stated outcome; a fact of `reached: no` or `fails without mechanism: no` is a NO whatever the test text says.

**Never skipped under `--changed-files`.** An assertion whose evidence is a signed execution witness (`test_attested`), one that names no file at all (a glob such as `test_exists`, or a `scope` such as the sound witnesses), and one whose file is a test file (`function_exists` / `class_exists`) are always verified, in both tiers, when `--changed-files` is set: what a test evidences is the code it exercises, so its own file being unchanged says nothing about the claim, and a claim over a glob or a scope is not scoped by a file list at all. A test file is recognised by layout (`tests/`, `test/`, `__tests__/`, `test_*`, `conftest*`, `*_test.*`, `*_spec.*`, `*.test.*`, `*.spec.*`); repositories whose tests live outside the conventional layouts, e.g. `specs/auth.py`, add `--test-file-pattern '<regex>'` (also `MIPITI_TEST_FILE_PATTERN`), which marks additional repository-relative paths in addition to the heuristic.

```yaml
      - run: pytest --junitxml=report.xml --cov --cov-context=test && coverage json --show-contexts -o coverage.json
      - uses: Mipiti/mipiti-verify@<pinned-sha> # vX.Y.Z
        with:
          api-key: ${{ secrets.MIPITI_API_KEY }}
          ci-key: ${{ secrets.MIPITI_CI_KEY }}
          junit-report: report.xml
          coverage-report: coverage.json
```

#### Dependence and reach in a job of their own

`attest-dependence` and `attest-reach` run your tests, so the action does not run them: its step holds the Mipiti API key, the tier-2 provider key and any signing key it is given, and a test, or anything the test imports, can read its own process's environment or print it into the log. Setting `dependence-pairs` or `reach-pairs` fails the step and says so. Run the two commands with the CLI where none of those keys is, and the action reads what they signed:

- **In a job of their own** (recommended). Within one job, a process a test starts can outlive its step and share the runner with the later step that holds the keys; another job runs on a fresh runner. The test job needs `id-token: write` to sign keylessly, and one secret, `MIPITI_CI_KEY`, to read the paths of fetched pairs. It uploads `.mipiti/attestations/` and the verify job downloads it into its checkout: an attestation names the workflow and commit it was signed under, so the verify job, in the same workflow run at the same commit, accepts it (see "Tests and verification in separate jobs" above).
- **In an earlier step of the same job.** The keys are then in no test's process, which stops a test reading or printing them; it does not stop a process the test step leaves running.

Both commands, and `attest-construction`, refuse to start in a step whose environment holds a Mipiti key (`MIPITI_API_KEY`, a machine's key, the seen key, a key a run is signed with), and what they start is not handed the two they may hold: the attestations' own signing key and `MIPITI_CI_KEY`. The pairs a model names are therefore fetched first, by `mipiti-verify fetch-pairs MODEL_ID` in a job that holds the API key and runs nothing, and passed on as a file. The file holds each assertion as Mipiti holds it: paths encrypted, test and symbol names and the description in the clear, so anyone who can download the workflow's artifacts can read those. The job that runs the tests checks each approval against `.mipiti/approvers` itself, so an altered file can name no test your side did not approve. A repository that names its pairs with `--pair` needs no `pairs` job.

What stays open: a job that signs keylessly lets its tests sign as that workflow too, so a malicious test could sign a false result. It could also read `MIPITI_CI_KEY` from the command that started it, which opens paths it can list for itself and approves nothing. No other Mipiti key is where it could be read.

```yaml
jobs:
  pairs:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<pinned-sha> # vX.Y.Z
      - run: pip install mipiti-verify
      - run: mipiti-verify fetch-pairs MODEL_ID   # runs nothing of the project's
        env:
          MIPITI_API_KEY: ${{ secrets.MIPITI_API_KEY }}
      - uses: actions/upload-artifact@<pinned-sha> # vX.Y.Z
        with:
          name: mipiti-pairs
          path: .mipiti/test-pairs.json
          include-hidden-files: true   # the directory's name begins with a dot

  test:
    needs: pairs
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write          # signs the attestations keylessly
    steps:
      - uses: actions/checkout@<pinned-sha> # vX.Y.Z
      - uses: actions/download-artifact@<pinned-sha> # vX.Y.Z
        with:
          name: mipiti-pairs
          path: .mipiti/
      - run: pip install mipiti-verify   # and your project's test dependencies
      - run: pytest --junitxml=report.xml
      - run: |
          mipiti-verify attest-tests --junit report.xml
          mipiti-verify attest-dependence --pairs-from .mipiti/test-pairs.json
          mipiti-verify attest-reach --pairs-from .mipiti/test-pairs.json
        env:
          MIPITI_CI_KEY: ${{ secrets.MIPITI_CI_KEY }}   # reads the paths; handed to no test
      - uses: actions/upload-artifact@<pinned-sha> # vX.Y.Z
        with:
          name: mipiti-attestations
          path: .mipiti/attestations/
          include-hidden-files: true   # the directory's name begins with a dot

  verify:
    needs: test
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write          # signs the verification run
    steps:
      - uses: actions/checkout@<pinned-sha> # vX.Y.Z
      - uses: actions/download-artifact@<pinned-sha> # vX.Y.Z
        with:
          name: mipiti-attestations
          path: .mipiti/attestations/
      - uses: Mipiti/mipiti-verify@<pinned-sha> # vX.Y.Z
        with:
          api-key: ${{ secrets.MIPITI_API_KEY }}
          ci-key: ${{ secrets.MIPITI_CI_KEY }}
          all: true
          tier2-provider: openai
          tier2-api-key: ${{ secrets.OPENAI_API_KEY }}
          require-attestation: true
```

The action's container user cannot write the downloaded directory, which belongs to the runner's user; it reads a copy of the attestations there and writes its own beside the copy, so `junit-report` still works in the verify step. The post-quantum companion (`workspace-pq-signing-key`) signs the verification run, so it belongs in the verify job; no `attest-*` command reads it.

#### Runners

`attest-dependence` and `attest-reach` execute tests through a runner adapter, detected from the project's files; `--runner <name>` overrides it, and `--run-cmd` selects the command runner. In a polyglot checkout the language of the mechanisms breaks the tie; a checkout with no marker at all is treated as pytest.

| Runner | Detected by | Selects one test with | Needs installed | Coverage for `attest-reach` | Disables a mechanism by |
|---|---|---|---|---|---|
| `pytest` (also cocotb suites driven by pytest) | `pytest.ini`, `setup.cfg`, `tox.ini`, `conftest.py`, or `pyproject.toml` with pytest config / a `tests/` tree | node id, or `-k <name>` | `pytest`; `coverage` for reach | `coverage run` + `coverage json --show-contexts` | import-time stub (plugin) for Python; source mutation for Verilog / SystemVerilog / VHDL |
| `jest` | `package.json` with a `jest` dependency or key, `jest.config.*` | `--runTestsByPath <file> -t '^<name>$'` | `jest` (local `node_modules/.bin` or `npx --no-install`) | `--coverage --coverageReporters=lcov` | setup file via `--setupFilesAfterEnv` that `jest.mock`s the module path |
| `vitest` | `package.json` with `vitest`, `vitest.config.*` | `vitest run <file> -t '^<name>$'` | `vitest`; `@vitest/coverage-v8` or `-istanbul` for reach | `--coverage.enabled --coverage.reporter=lcov` | temporary config that extends the project's with a `setupFiles` entry whose `vi.mock` replaces the export |
| `mocha` | `package.json` with `mocha`, `.mocharc.*` | `mocha <file> -g '^<name>$'` | `mocha`; `c8` or `nyc` for reach | `c8 --reporter=lcov` (else `nyc`) | `--require` file that patches the CommonJS export object in place |
| `go` | `go.mod` (root or one level down) | `go test -run '^<Test>$' <pkg>` (`pkg::TestName` selects the package) | `go` | `-coverprofile` + `-coverpkg=./...`, converted to LCOV | source mutation, `go build ./...` check |
| `cargo` | `Cargo.toml` | `cargo test <path> -- --exact` | `cargo`; `cargo-llvm-cov` for reach | `cargo llvm-cov test --lcov` | source mutation, `cargo check --tests` |
| `maven` | `pom.xml` | `-Dtest=Class#method` (`Class::method`) | `mvn` | JaCoCo (`jacoco-maven-plugin` must be in the pom) → `target/site/jacoco/jacoco.xml` | source mutation, `mvn -DskipTests compile` |
| `gradle` | `build.gradle`, `build.gradle.kts` | `test --tests Class.method` | `gradle` or `./gradlew` | JaCoCo (`jacoco` plugin applied, XML report enabled) | source mutation, `compileJava` / `compileKotlin` |
| `dotnet` | `*.sln`, `*.csproj` | `dotnet test --filter FullyQualifiedName~Class.Method` | `dotnet` | `--collect "XPlat Code Coverage"` (coverlet, Cobertura) | source mutation, `dotnet build` |
| `rspec` | `.rspec`, or `Gemfile` + `spec/` | `rspec <file> -e <name>` (`bundle exec` with a Gemfile) | `rspec`; `simplecov` for reach | SimpleCov `.resultset.json`, converted to LCOV | not supported (recorded as `error`) |
| `phpunit` | `phpunit.xml*` | `phpunit --filter <name> <file>` | `phpunit` (`vendor/bin` first); xdebug or pcov for reach | `--coverage-clover`, converted to LCOV | not supported (recorded as `error`) |
| `command` | `--run-cmd` given | the command with `{test}` substituted; exit 0 passed, 1 failed, anything else `error` (wrap a harness so a failing test exits 1: `... || exit 1`) | whatever the command needs | `--coverage-cmd` (defaults to `--run-cmd`) then `--coverage-file <report>`: LCOV, Cobertura, JaCoCo or coverage.py JSON | source mutation in any language below |

**Source mutation.** For Go, Rust, Java, Kotlin, C, C++, C#, Swift, Verilog, SystemVerilog and VHDL the mechanism is disabled by rewriting its definition in place for the duration of the one run: a function or method body becomes one that aborts (`panic`, `panic!`, `throw`, `abort()` with `#include <stdlib.h>` added when missing, `fatalError`); a class, struct or `impl` has every method body replaced; a Verilog `module` becomes a stub with the same header whose outputs are driven to `x` (a non-ANSI module keeps its body port declarations, re-emitted verbatim; a port the header names without a declaration, or a declaration the header does not name, is `error` with the reason); a `function` / `task` body becomes `$fatal`; a labelled `always` / `initial` block, a `property` or `sequence` (with every assertion that instantiates it) or a labelled `assert` is removed; a VHDL `architecture` body is emptied, a labelled `process` removed, a `function` / `procedure` body replaced by `assert false ... severity failure`. Name the kind when a bare name would be ambiguous: `rtl/alu.sv::module:alu`, `rtl/fsm.sv::always:seq_logic`, `rtl/alu.sv::assert:a_no_overflow`, `rtl/top.vhd::process:p_clk`. Source mutation needs a clean git checkout (`git` on `PATH`, the file committed with no uncommitted changes): that is how a run proves it can restore the file whatever happens. Outside a git checkout every mutation pair is `error` with a reason saying so; `--strategy hook` is the way through for the `go` and `cargo` runners and the command runner, and Python and JavaScript need no checkout at all because pytest and jest / vitest / mocha disable a mechanism at runtime rather than by rewriting a file. Four invariants hold for every mutation: the definition must be isolated exactly by the language layer (a parser, or the HDL keyword scanner, which reads the name at the block's own start; a line-heuristic `block` span may be a different definition, and a mutation of the wrong block can still compile, which would attribute a test's outcome to the wrong mechanism, so such a pair is `error` with reason `definition not isolated exactly (install mipiti-verify[ast] and its parsers, or nominate a unique symbol)`); the file must be committed with no uncommitted changes (otherwise the pair is `error`, so a run can never leave a change behind the tree did not already have); the mutated tree is compile- or lint-checked before the test runs (`go build`, `cargo check`, `mvn compile` / `gradle compileJava` / `javac`, `kotlinc`, `cc -fsyntax-only`, `dotnet build`, `swift build` / `swiftc -typecheck`, `verilator --lint-only` / `slang --lint-only` / `iverilog -t null`, `ghdl -a` / `nvc -a`, whichever is present), and a failing check is `error` with the tool's output as the reason, never `failed`; and the original bytes are written back afterwards and verified by hash, whatever happened in between.

**Suite mode: dependence from a whole-suite run.** A simulator or a Makefile harness often has no way to run one test, and its pass/fail is a JUnit report rather than an exit status. `attest-dependence --suite-cmd "<command>" --suite-junit <report>` covers that route with any runner (the runner supplies the disable strategy; the command runs the tests): pairs are grouped by mechanism, and for each distinct mechanism the mechanism is disabled (same compile/lint gate, same byte-exact restore), the suite command runs once, and the report it wrote gives every nominated test naming that mechanism its outcome: `passed`, `failed`, or `error` from the report as they are (an errored test did not pass, so it counts as dependence); a test the report skipped is `error` with reason `skipped under mutation`; a test absent from the report is `error` with reason `not in report`; a command that wrote no report is `error` with reason `no report` for every pair on that mechanism, as is a failed gate. `--timeout` applies per suite run and `--total-timeout` across mechanisms; a mechanism that would start after the budget records its pairs as not run. The result is the same `kind: "dependence"` attestation, so verification reads it unchanged. A stale report is removed before each run so an old one can never be read as this run's.

**Strategy B: hook-instrumented build (`--strategy hook`).** The mutation strategy above recompiles once per mechanism. A compiled codebase that would rather build once can place a *tripwire* inside each mechanism instead, and `attest-dependence --strategy hook` (also `attest-reach --strategy hook`) builds once with the tripwires compiled in, then runs each nominated test with its mechanism named. The contract, stated exactly:

- The tripwire goes **inside the mechanism's own body**, and nowhere else: never in a test helper, a fixture, `TestMain`, a constructor the tests share, or a module initialiser. It is gated out of production builds by a build flag (Go build tag `mipiti_hooks`, Rust feature `mipiti_hooks`, C/C++ `MIPITI_HOOKS`, Swift `MIPITI_HOOKS`, Verilog `` `MIPITI_HOOKS ``, a VHDL generic); Java and Kotlin have no build-time gate, so their check is compiled always and is inert unless the variable is set.
- It reads `MIPITI_DISABLE_MECHANISM` (a plusarg or generic for HDL) and, **only when the value equals its own mechanism id**, aborts with a message that carries `mipiti-hook <file>::<symbol> at <file>:<line>`, where `<file>:<line>` is the tripwire's own position. Any other value, including unset, is a no-op.
- The verifier runs the go runner as `go test -c -tags mipiti_hooks` (one test binary per package, built once), cargo as `cargo test --no-run --features mipiti_hooks`, and the command runner as `--build-cmd` once (with `-DMIPITI_HOOKS`, `+define+MIPITI_HOOKS`, or whatever the build takes) then `--run-cmd` per pair with `{test}` and `{mechanism}` substituted and the variable set. No source is rewritten and the tree need not be clean. pytest, jest, vitest and mocha refuse `--strategy hook` with a reason: they disable at runtime already.

Why the placement rule: a tripwire in a helper every test calls fires for every test, and one placed next to the mechanism rather than in it fires for tests that never reached the mechanism. Either would credit dependence the tests do not have. Two checks make a misplaced tripwire visible instead of credited, and both are recorded in the attestation:

1. **Location proof.** A failing run is credited as dependence only when its output carries the marker for *this* mechanism and the marker's `<file>:<line>` falls inside the mechanism's exactly located definition (the same `symbol` scope the mutation strategy requires). A test that failed without the marker records `error` with reason `test failed without the hook firing` (it could be any failure); a marker outside the span or in another file records `error` with reason `hook fired outside the mechanism`, one for another mechanism `a hook for a different mechanism fired`. The location is recorded on the `fails_without` entry as `hook_location`.
2. **Control run.** Before any pair, every nominated test runs once with `MIPITI_DISABLE_MECHANISM=mipiti-control-<random>`. Every test must pass. Any failure records `error` with reason `hook fires unconditionally (control run failed)` for every pair and the run stops. The run is recorded at the predicate level as `control_run: {status, mechanism, tests}`, and the record carries `strategy: "hook"`.

Helper snippets, one per language (these are the whole helper; there is no library to install):

```go
// hooks_on.go
//go:build mipiti_hooks

package guard

import ("fmt"; "os"; "runtime")

// Tripwire aborts when MIPITI_DISABLE_MECHANISM names this mechanism.
func Tripwire(id string) {
	if os.Getenv("MIPITI_DISABLE_MECHANISM") != id {
		return
	}
	_, file, line, _ := runtime.Caller(1)
	panic(fmt.Sprintf("mipiti-hook %s at %s:%d", id, file, line))
}

// hooks_off.go
//go:build !mipiti_hooks

package guard

func Tripwire(string) {}

// in the mechanism:
func RequireToken(t string) bool {
	Tripwire("internal/auth/guard.go::RequireToken")
	...
}
```

```rust
#[cfg(feature = "mipiti_hooks")]
macro_rules! mipiti_tripwire {
    ($id:expr) => {
        if std::env::var("MIPITI_DISABLE_MECHANISM").as_deref() == Ok($id) {
            panic!("mipiti-hook {} at {}:{}", $id, file!(), line!());
        }
    };
}
#[cfg(not(feature = "mipiti_hooks"))]
macro_rules! mipiti_tripwire { ($id:expr) => {}; }

pub fn require_token(t: &str) -> bool {
    mipiti_tripwire!("src/guard.rs::require_token");
    ...
}
```

```c
/* mipiti_hooks.h */
#ifdef MIPITI_HOOKS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define MIPITI_TRIPWIRE(id) do { const char *v = getenv("MIPITI_DISABLE_MECHANISM"); \
    if (v && strcmp(v, (id)) == 0) { fprintf(stderr, "mipiti-hook %s at %s:%d\n", (id), __FILE__, __LINE__); abort(); } } while (0)
#else
#define MIPITI_TRIPWIRE(id) do {} while (0)
#endif

int require_token(const char *t) {
    MIPITI_TRIPWIRE("src/guard.c::require_token");
    ...
}
```

```java
// No build-time gate in Java or Kotlin: compiled always, inert unless the variable is set.
final class MipitiHooks {
    static void tripwire(String id) {
        if (!id.equals(System.getenv("MIPITI_DISABLE_MECHANISM"))) return;
        StackTraceElement at = new Throwable().getStackTrace()[1];
        throw new IllegalStateException("mipiti-hook " + id + " at " + at.getFileName() + ":" + at.getLineNumber());
    }
}
```

```swift
@inline(__always) func mipitiTripwire(_ id: String, file: StaticString = #file, line: UInt = #line) {
    #if MIPITI_HOOKS
    if ProcessInfo.processInfo.environment["MIPITI_DISABLE_MECHANISM"] == id {
        fatalError("mipiti-hook \(id) at \(file):\(line)")
    }
    #endif
}
```

```verilog
// inside the module, compiled with +define+MIPITI_HOOKS; the run passes +MIPITI_DISABLE_MECHANISM=<id>
`ifdef MIPITI_HOOKS
  string mipiti_target;
  initial if ($value$plusargs("MIPITI_DISABLE_MECHANISM=%s", mipiti_target) && mipiti_target == "rtl/alu.sv::module:alu")
    $fatal(1, "mipiti-hook rtl/alu.sv::module:alu at %s:%0d", `__FILE__, `__LINE__);
`endif
```

```vhdl
-- a generic on the entity, set by the simulator (-gMIPITI_DISABLE_MECHANISM=<id>); inside the architecture:
assert MIPITI_DISABLE_MECHANISM /= "rtl/alu.vhd::architecture:rtl"
  report "mipiti-hook rtl/alu.vhd::architecture:rtl at rtl/alu.vhd:" & integer'image(42) severity failure;
```

For a Java file the marker's `<file>` is the bare source file name; the location proof accepts a marker whose path ends with the mechanism's file. Reach under `--strategy hook` runs each test alone under coverage against the same build with the variable unset.

**Suite mode: reach from a whole-suite run.** `attest-reach --suite-cmd "<command>" --coverage-file <report>` runs the suite ONCE under coverage and reads the report (any accepted format). Every nominated test records the lines the suite executed in its mechanism's file as `suite_reached`, and the record carries `reach_scope: "suite"`; each entry's `status` is the command's exit (`passed` on 0), a command that could not run or wrote no report is `error` with the reason for every pair. This is stated exactly for what it is: per-test reach is undefined for a harness that cannot run one test alone, so suite mode records suite reach as information and never credits reach. Only per-test `attest-reach` establishes the fact.

```bash
# Verilator or Icarus harness whose Makefile runs every testbench and writes JUnit:
# one make per mechanism, the RTL mutated and linted first
mipiti-verify attest-dependence --suite-cmd "make sim JUNIT=out.xml" --suite-junit out.xml \
  --pair 'tb_alu_overflow=rtl/alu.sv::module:alu' \
  --pair 'tb_fsm_reset=rtl/fsm.sv::always:seq_logic'
```

**Examples.**

```bash
# Go: go test -run selects the test; go build checks the mutated tree; reach through -coverprofile
mipiti-verify attest-dependence --pair 'internal/auth::TestRequiresToken=internal/auth/guard.go::RequireToken'
mipiti-verify attest-reach      --pair 'internal/auth::TestRequiresToken=internal/auth/guard.go::RequireToken'

# jest: file::test name; the export is mocked for the run
mipiti-verify attest-dependence --pair 'src/auth.test.ts::rejects a missing token=src/auth.ts::requireToken'
mipiti-verify attest-reach      --pair 'src/auth.test.ts::rejects a missing token=src/auth.ts::Auth.check'

# cocotb driven by a Makefile: the command runner, the RTL mutated and linted with whichever of verilator / slang / iverilog is installed
mipiti-verify attest-dependence --run-cmd 'make -C sim sim TESTCASE={test}' \
  --pair 'test_alu_overflow=rtl/alu.sv::module:alu'

# Verilator harness: coverage written by the run and converted to LCOV, then read for the one test
mipiti-verify attest-reach --run-cmd 'make -C sim run TEST={test}' \
  --coverage-cmd 'make -C sim run TEST={test} COVERAGE=1 && verilator_coverage --write-info sim/coverage.info sim/coverage.dat' \
  --coverage-file sim/coverage.info \
  --pair 'test_alu_overflow=rtl/alu.sv::always:alu_ff'
```

### Action Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `api-key` | **Yes** | | Mipiti API key (`mv_` verifier scope) |
| `model-id` | No | `""` | Specific model ID (omit if using `all`) |
| `all` | No | `false` | Verify all models in the workspace |
| `tier2-provider` | No | `""` | AI provider: `openai`, `anthropic`, or `ollama` |
| `tier2-model` | No | `""` | Model name; empty for the provider's default (`gpt-6-luna`, `claude-sonnet-5-5`, `llama3.1`) |
| `tier2-api-key` | No | `""` | Provider API key (OpenAI or Anthropic) |
| `ci-key` | No | `""` | CI's key to the repository's encrypted paths, held as a CI secret (see [Setting a repository up](#setting-a-repository-up)). Without it no check that names a file can run |
| `project-root` | No | `"."` | Project root directory |
| `reverify` | No | `true` | Re-verify all assertions, not just pending. Catches regressions. |
| `dry-run` | No | `false` | Run verifiers but don't submit results |
| `concurrency` | No | `1` | Max concurrent Tier 2 LLM calls |
| `scope-max-files` | No | `5000` | The most files one assertion's `scope` may hold |
| `scope-max-file-mib` | No | `2` | The largest file a `scope` may hold, in MiB |
| `scope-max-total-mib` | No | `32` | The most source one assertion's `scope` may hold in all, in MiB |
| `base-url` | No | `https://api.mipiti.io` | API base URL |
| `sigstore-tuf-url` | No | `""` | Custom Sigstore TUF root URL for private deployments (default public `sigstore.dev`) |
| `sigstore-trust-config` | No | `""` | Path to a pre-downloaded Sigstore ClientTrustConfig JSON for fully air-gapped CI (skips all TUF fetches) |
| `workspace-signing-key` | No | `""` | The workspace's PEM ECDSA P-256 private key, its text (a secret as held) or a file's path: it signs the run's statement offline. Used when no OIDC token is available (Jenkins, Buildkite, self-managed GitLab without ID tokens) or when `signing-prefer=workspace` |
| `workspace-pq-signing-key` | No | `""` | The workspace's post-quantum companion, a PEM ML-DSA-87 private key (its text or a file's path), or a key held in a key service (`awskms:`, `gcpkms:`, `vault-transit:`; see "Holding the companion in a key service"): every attested submission (workspace key, customer key or keyless) also carries an ML-DSA-87 signature by it |
| `signing-prefer` | No | `sigstore` | When both an OIDC token and a workspace key are available, prefer this signer (`sigstore` or `workspace`) |
| `require-attestation` | No | `false` | Fail the run when no attestation is produced. Default behaviour is to log a warning and submit unsigned when both Sigstore and workspace-ECDSA signing are unavailable; set to `true` for security-sensitive CI gates that should fail-close on missing attestation |
| `junit-report` | No | `""` | JUnit XML report(s) your test step wrote, relative to `project-root`; recorded as a signed test-result attestation before verifying |
| `attestation-env` | No | `""` | Environment variable names the attestation records |
| `attestation-signing-key` | No | `""` | ECDSA P-256 key (PEM: its text or a file's path) to sign attestations on CI without a workload identity |
| `coverage-report` | No | `""` | coverage.py JSON export with contexts, relative to `project-root`; passed to `attest-tests --coverage` so each test records what it reached |
| `seen` | No | `true` | Report the code each model has not seen (see [`seen`](#seen-the-code-a-model-has-not-seen)): keyed tokens, counts, and locations encrypted to the machines `.mipiti/seen-agents` lists. Needs `fetch-depth: 0` on the checkout. `false` turns it off |
| `seen-key` | No | `""` | The seen key: a secret from your CI's secret store, or `awskms:` / `gcpkms:` / `vault-transit:` naming a MAC key. Without it a run reports counts only |
| `seen-fail` | No | `false` | Fail the step where the seen check leaves something for a review or cannot run (`true`), or only where that code is in a component whose objectives reach a tier (`low`, `medium`, `high`, `critical`); otherwise a warning |
| `dependence-pairs`, `reach-pairs` | No | `""` | Not run by the action: setting either fails the step. The commands run tests, and this step holds the Mipiti and provider keys; run them with the CLI where no key is (see [Dependence and reach in a job of their own](#dependence-and-reach-in-a-job-of-their-own)) |

### Action Output

| Output | Description |
|--------|-------------|
| `content-hash` | SHA-256 hash of verified assertions (`sha256:<hex>`). Use with `actions/attest-build-provenance` for Sigstore attestation. |

## Two-Tier Verification

**Tier 1 (Mechanical)** — <!--ASSERTION_TYPE_COUNT-->31<!--/ASSERTION_TYPE_COUNT--> typed assertion checks, deterministic code analysis, no external API calls. No assertion type executes project code.

Every type declares the CLASS of fact its verdict reports. The class is a property of the check, not of the wording of the claim it is attached to, and it is what decides whether a pass can carry a claim about every case or only about the case it saw:

| Soundness class | What a pass reports | Types |
| --- | --- | --- |
| `presence` | A named construct, configuration value, dependency, file or pattern occurrence exists in the tree. Existence, not behaviour: a test FILE existing is presence. | `function_exists`, `class_exists`, `decorator_present`, `function_calls`, `import_present`, `file_exists`, `file_hash`, `config_key_exists`, `config_value_matches`, `env_var_referenced`, `dependency_exists`, `dependency_version`, `parameter_validated`, `error_handled`, `middleware_registered`, `http_header_set`, `test_exists`, `module_exists`, `module_instantiated`, `port_exists`, `parameter_defined`, `signal_exists`, `sva_assertion_present`, `register_reset` |
| `under_approximating_scan` | A syntactic scan over a subject, with no false-positive guarantee. A clean scan proves the absence of the syntactic form, and nothing more. | `pattern_matches`, `pattern_absent`, `no_plaintext_secret` |
| `existential_witness` | A signed statement that a named execution ran and passed at this commit. It proves the path it drove, not any other path. | `test_attested` |
| `function_invariant` | Every way through one named function was read, and what is stated of it holds on all of them, for any caller. It says nothing of any other function, so it never carries a claim about every site. | `function_gated` |
| `sound_over_approximation` | Every site in a declared scope that could violate the property was enumerated, and each is a declared safe form or a reviewed exception. Sound modulo the declared sink list. | `sink_default_deny` |
| `by_construction` | The sink accepts only a declared boundary type, and every construction site of that type is itself default-denied. | `typed_boundary` |

The RTL and hardware types (`module_exists` through `register_reset`) read Verilog, SystemVerilog and VHDL. Of the two sound witnesses `sink_default_deny` reads them too, for the values given to a signal or a port (see [Signals and ports](#signals-and-ports-in-a-hardware-description)); `typed_boundary` refuses them.

### Sound witnesses (`sink_default_deny`, `typed_boundary`)

These two are the only types whose pass is a statement about EVERY site in a scope rather than about one place. They take no `file`: their subject is a `scope` of repository-relative paths, directories or globs.

`sink_default_deny` — over every source file in `scope`, every site of a declared sink receives, at each guarded position, only a form the declared `safe_forms` vocabulary accepts, or is an allowlisted site with a reviewed reason. A sink is a call, a constructor or a macro invocation. The accepted forms are `literal`, `named_constant` (a name that can only be a literal the same file writes, as said below), `literal_concat` (every operand safe; a template with any expression part is a violation) and `parameter_binding` (a data structure written at the site — an array, list, tuple, map or dictionary literal — every element of which is itself one of the accepted forms; decided from the value and its elements, never from the position it sits in).

`typed_boundary` — every guarded sink position receives a value whose static form is a construction of `boundary_type` through one of the declared `constructors`, and every construction site of that type in scope receives only literal or named-constant arguments, or is allowlisted.

A verdict of either type reports, beside the pass or fail, how many sites of the declared sinks the run decided and how many of those stand on a reviewed exception rather than on a form it admitted. A claim about every site is worth exactly what the enumeration behind it is worth, so the run states the size of that enumeration as data a reader can act on rather than as a sentence a reader has to trust. Every run of these types states both, a refused one included: a run that decided nothing reports nothing decided, so a later run is never read against an earlier run's numbers. Neither is ever read from the assertion — a count of what a run examined is a fact only that run holds — and a check that reads no whole subject states neither. `function_gated`, whose subject is one function, states one site where it read the function and none where it could not.

What makes the verdict worth something is what the check REFUSES:

- A scope that matches nothing, a file it cannot read, a file whose extension names no language, a file the language's parser rejects, and a file in a language this install has no parser for are all failures. A pass never comes from an empty enumeration, and never from a search that saw a name without seeing what was handed to it. Reading a language other than Python needs the parsers: see [Parsers](#parsers) (the GitHub Action image already carries them). The refusal names the remedy.
- A file its compiler may read otherwise than its text shows is a refusal, with the line and the reason. Every file is UTF-8, with no control character beside tabs and line ends (a form feed may stand on a line of its own), and names no other encoding. Outside its strings and comments a character beyond ASCII is a plain letter or digit of a name; in a hardware description there is none outside the comments. What a language rewrites before it reads the code is refused where that could change the code: a character written by its number in Java, outside letters, digits and spaces; a name split over two lines or a trigraph in C and C++; a comment that starts on a directive's line inside a quote or free text (`#define A "a/*"`, `#warning don't /*`); a condition inside a comment or a text in C#; a pattern between two slashes in Swift (write `#/…/#`); `<?` in PHP, or an attribute holding a text of many lines; C code in a Go file's comments; a Ruby word that is a call or a sum depending on a variable. So is a name put together where a function is given another one for the linker. `function_gated` holds its file to the same.
- A sink that is given a second name where it is declared (`@JvmName`, `@_cdecl`, `export_name`, an `alias`) is flagged there: declare that name too.
- In C and C++ `ready && run(x);` and `a * run(x);` inside a function call `run` where the first name is a variable and declare it where that is a type. Both are flagged: write the call as a statement of its own.
- A link anywhere in the region a scope entry searches is a refusal, matched or not: a pattern walk does not descend through a linked directory, and a linked file names content under a path the tree does not own, so an enumeration that met one would be short of what the entry names with nothing to say so. Name the target's own path.
- A scope whose files come to more than 32 MiB together is a refusal, as is one over 5,000 files or holding a file over 2 MiB. Every file in scope is read and parsed at once, so a scope inside the other caps can still be more than a run can hold; that arrives as "narrow it", never as a killed job. Whoever runs the check may set each of the three on its own, for the machine it runs on: `--scope-max-total-mib`, `--scope-max-files` and `--scope-max-file-mib`, or the action's inputs of those names. A run holds about 40 times the size of the Python it reads, so the total is the one that decides its memory. No assertion can set them, and a scope past one is refused whatever it is, so they never change what a pass covers.
- A chain of functions forwarding into a declared sink deeper than 12 hops is a refusal: the sink set had not closed over the scope when the budget ran out, and an unclosed sink set means sites that were never enumerated. Declare the outermost of them in `wrappers`.
- Every site it could not classify counts as a violation. Reflection, dynamic evaluation, a macro body naming a sink, a shell invocation built from a variable, and a sink handed on as a value are violations too. So is the sink's name written as text (`getattr(v, "verify")`, `v["verify"]`, `:verify`) and a member looked up by a name the source does not show (`getattr(v, name)`, `v[name]`), unless every text the name may be is written in the same file, or what is looked up is only compared, shown as text, read for a member or looped over. In JavaScript and TypeScript a numeric index is recognised where every value given to it is a number, and a lookup in a constant table is accepted where the file writes every value in the table and only reads it.
- A call is matched by the last name of what it calls, whatever that is called on: `make(x).verify(…)` and `items[i].verify<T>(…)` are calls of `verify`. A sink declared by a path is matched the same way, so `lib.verify` is every `verify` in the scope: once imported by name, or held in a variable, the call no longer shows where it came from. Calls, constructions and macro invocations of one name are one sink, and where several declarations share a name, every position any of them names is guarded. A declared name no call could match (one written with parentheses, or with a mark the language puts beside a name, such as `$q` in PHP) is a refusal.
- In software, a place that is stored into (`page.innerHTML = x`) is refused as a sink. A value also reaches it where no store is written: an object is built with it, or filled whole by a parser or a mapping that names no member. Declare the function the value goes through. For a browser's own members, a Trusted Types policy makes that one function, and a signed browser test (`test_attested`) shows that the page enforces it.
- A scope that holds both software and a hardware description is refused: the two are judged apart, each under its own scope. In a hardware description a sink is a signal or a port, as [below](#signals-and-ports-in-a-hardware-description), never something called or placed.
- A sink that is only mentioned in the scope, and never called, was not judged, and the run is a refusal.
- A new name given to a sink (an import alias, a rebinding) is a sink itself, in every file where it can be used. So is a function in scope that forwards its parameter into a guarded position at a site a reviewed exception excuses: its callers are then judged in its place. Without an exception the forwarding call fails the run where it is, whatever its callers pass. Both are found by a fixpoint over the scope. Wrappers the check cannot see are declared in `wrappers`.
- A name is a constant only where it can be nothing but the literal the file writes for it. The file declares it once and does nothing to it but read it; anything else done to it, or not recognised, makes it none, and so does a parameter, a loop variable or a pattern of the same name (in Python this is decided per function, elsewhere per file, so give such a value a name of its own). The language lets nothing give it another value: `const` in JavaScript, TypeScript, Go and PHP, `const val` in Kotlin, `const` or `static` in Rust, a `final` field in Java, `const` or `readonly` in C#, `let` in Swift, a frozen text, a number or a symbol in Ruby, a `#define` of one literal or a `const` that cannot be pointed elsewhere in C and C++, and in Python a text, a number or a tuple of them at the top of the module, in a file that stores under no computed name. And nothing around the use may supply another value under that name unseen: a class with a base, a `partial` class, a class in Kotlin, Swift or Ruby other than the one that holds the constant, a namespace, a header included after it.
- A name is a construction where it is such a constant given what a constructor made, or a name of the function's own given it by a statement that always runs before the use. In PHP, C and C++, where a call may take the name itself, it may only be read from or handed to a sink.
- C++ constructs a value where no call is written (`T x = y`, `f({y})`), so a sink of kind `constructor` is refused in a scope holding C or C++, and every place the type of a sink or of a boundary is named is flagged. Make such values through a function, and declare that.
- A function handed to one of the language's own functions that will call it (`array_map` in PHP, `reduce` or `to_proc` in Ruby) must be shown there: written in place, or named by one piece of text.
- An argument that may fill a guarded position is guarded: an unpacked list or keyword set, and a keyword whose position the call does not show.
- An allowlist entry must name a file, a site, a callee, a reason and a reviewer, and must match a site the check actually flagged. The site is never a line number: it is what [`mipiti-verify sites`](#sites--list-the-flagged-calls-as-exceptions-to-review) prints for the call, the digest of the outermost function around it (the whole statement where there is none), with the line that opens the class or block around that, and the call's place in it. So an entry stays right when code around the function moves, and matches nothing once the function itself is changed, when the call is to be reviewed again. It excepts one call: the same function written twice needs two entries. What an entry does not notice is a change elsewhere that alters what the call is given, such as in a caller or an import, which is what its reason has to answer for. A stale entry fails the run, and the allowlist content is inside the evidence hash, so editing it reopens review. An exception excepts a site the run examined, so the list cannot be longer than the sites in scope, and a run whose every flagged site is an exception — with nothing anywhere in the scope admitted by form — has decided nothing mechanically and is a refusal, as vacuous as a scope the declared sinks never occur in.

`parameter_binding` is decided by what the structure was written with, because an element of a structure reaches the callee as surely as a value at the position does: a structure holding an interpolation, a name that is not a constant, a call or another structure is a violation, and so is one no element could be read from. Whether a callee treats such a value as data or as the statement it runs is a property of the callee, which this check does not read — the same boundary every other form stops at — so a sink that takes bound values in a later argument is declared by naming the statement position in `positions`, which leaves the data positions unguarded.

The residual, stated in the result and reviewed by tier 2, is the sink list itself: a sink reached under a name that appears in neither `sinks` nor `wrappers` is not enumerated. Four things a scope cannot show are residuals too: code outside the scope that gives a name another value while the program runs, a function outside it that calls what it is given by name, a macro in an included C or C++ header that changes what a line says, and a build that sets another source encoding or language version. Tier 2 is shown the inventory the mechanical tier built — every site with each argument's static form, every undeclared call into the sinks' receivers, every allowlisted site with its reason, and how many files each parser read — and answers whether the declared sinks are the sinks through which the stated `property` could be violated in that code. It never re-scans.

Two optional signed statements upgrade the two residuals the repository content cannot settle on its own: `attest-construction` records that your toolchain refuses a probe that builds the boundary type from a non-literal, and `attest-allowlist-review` records who stands behind the reviewed exceptions at this commit. Neither changes the verdict; both are stated in the facts a reader sees.

### Signals and ports in a hardware description

Over Verilog, SystemVerilog and VHDL, `sink_default_deny` judges the values a signal or a port is given. A sink is declared by its plain name with kind `assign`, and takes no `positions` and no `wrappers`:

```json
{"scope": ["rtl/"], "sinks": [{"callee": "debug_en_i", "kind": "assign"}], "safe_forms": ["literal", "named_constant"], "property": "Debug is never enabled."}
```

A pass says that every place in the files given that puts a value on that name, in any module, under every condition and macro definition those files hold, puts a fixed value or a reviewed exception. The name is judged wherever it is written: an assignment to it or to a part of it, a declaration with a value, a connection where its module is placed. So choose a name that is the signal's own; one that several modules use for different things is judged in all of them.

- **A use that is not understood fails.** A read, a declaration and a value given are recognised. Anything else is flagged where it stands: a `force`, a gate, a system call that may store, a task's output argument, a field of a structure, another name for the signal, a handle, a connection to a module no file of the scope holds. A connection by position or by `.*` to such a module is flagged too, since it may reach the name without writing it, and so is the name inside a string a simulator may take as a path.
- **A fixed value** is a literal, a constant every file binds to one (`localparam`, a package's parameter, an enumeration's label, a VHDL constant), a joining of them, or a choice between them. A module's `parameter` and a VHDL generic are none: whoever places the module sets them. Neither is the result of a VHDL operator where the design defines that operator, or uses a package the scope does not hold that might.
- **Another signal's value** is accepted only where that signal is declared as a sink too, its own values then being judged the same way. This is how a value is followed through an output port. Signals that only copy each other have decided nothing, and fail.
- **An input port** is given its value where its module is placed. One that nothing in the scope places is flagged, since its value comes from outside, and so is a placing that leaves it unconnected, or connects it only under a condition.
- **Macros and conditions** are written out before the files are read, every branch and every definition kept. A file is refused where that leaves its text in doubt: a macro no file defines, one the build may set before the files do (`` `ifndef X `` around its own definition), a condition that takes part of a statement, an included file the scope does not hold, a directive that changes the language, a `config`. Lines that `translate_off` hides from some tools are read both with and without them.
- **Every declared name must be given a value somewhere** in the scope, so a misspelt one fails.

What the files do not show is not seen, and the result says so: a file left out of the scope, a macro the build command sets, the library a name is mapped to, a test bench or a simulator that drives the signal from outside.

An exception names the whole module or design unit the line stands in, as it reads with its macros written out, so any change to that module calls for a new review.

### A function behind its check (`function_gated`)

`function_gated` — one named function does nothing the assertion does not name, and gives its caller nothing, until a check it makes has passed on the value the assertion names. Where a rule is enforced inside the function that does the protected thing, every caller runs it however the caller reached the function, so the claim needs no list of callers.

| Param | |
| --- | --- |
| `file`, `function` | The function, `Class.method` for a method. |
| `check` | What it calls to check, as the function writes it: `check`, `self.policy.check`. |
| `argument`, `source` | Which argument is the checked value (an index, a name, or `receiver`), and the names and literals that value is made of, in order: `["normalise", "request.cert"]`. A value taken out of another names its place: `"[1]"`, `".cert"`. Left out only for a check that is given nothing. |
| `passes` | What the check does where it passes: `returns` (the default: it raises otherwise), or the answer it gives, one of `true`, `false`, `null`, `zero`, `one`, `nonnegative`. |
| `on_refusal` | What the function returns where the check does not pass, if it does not raise or return the error: a literal, or `nothing`. Where it returns several values, each of them with a comma between two: `"", nil`. A name, a call or an expression is never taken for a refusal, because it does not show what it holds. In Go an error is returned only by a function whose last declared result is `error`. |
| `before` | Calls the function may make before the check, and where it refuses: the one that makes the error it raises is one of them (`["ValueError"]`). Each is shown to tier 2. |
| `property` | What the gate protects, for tier 2 to judge the check against. |

The function's statements are read from the first one. Until the check, each may only give a new name a value, refuse, or make a call listed in `before`; the check must be made on every way through; and where it does not pass the function must end there. What follows runs only once the check has passed, so it is not read. Python, JavaScript, TypeScript, Go, Java, C#, Rust, PHP, Ruby, Kotlin and Swift are read; a file in any other language is a refusal. C and C++ are refused because a macro in a header the check is not given may change what any line of the function says.

Whatever the check cannot read is a failure, never a pass with a remark. That includes a check inside a condition, a loop or an inner function, one whose failure is caught or whose answer is not looked at, one an operator may skip (`auth?.check(v)`), one a release build leaves out (`assert`), a call before it that `before` does not name, a store before it that the caller may see (a parameter given a value in C#, PHP or Swift, a named result in Go), a name given two values, a decorator or an annotation that may put another function in its place, and a constructor.

**The check must have answered.** The promise of an answer refuses nothing, and holds as true. So wait for the check (`await check(v)`), compare its answer whole with the one it passes with (`check(v) === true`, `check(v) is True`), or define it in the same file, where it is seen to answer at once: not `async`, no generator, and returning only literals and what operators make of them. In Java, C# and PHP a declared result of `void`, `bool`, `int` or `string` is enough. This is asked in Python, JavaScript, TypeScript, PHP and Ruby wherever an answer is only looked at for being true, and everywhere but Rust, Swift and Go for a check that raises. In Java and C# such a check counts as defined in the file only in the function's own class, with no base and not `partial`; in Kotlin, where another file may hold the function that is called, a check that raises is refused, so have it answer.

**The names must keep their functions.** Every place the file writes the function's name or the check's must be one the reader knows leaves it as it is: read, called, handed over, declared once. Anything else fails, whether or not it is known to change the name, and so does a file that runs text as code or stores under a name computed when it runs, and a check that a build may leave out or swap (`#[cfg]`, `#if`).

What a pass does not say: that the check refuses what it should, which a signed test (`test_attested`) shows and tier 2 judges; that no other function does the same thing unchecked; and that nothing outside the file replaces the function or its check, while the program runs or by a class that extends its own, or gives a word or an operator of the language another meaning (another file of a Go package may declare `nil`, another Ruby file may reopen `String`). A file that does so itself is refused, here and by the sink checks. Nor does it speak for code that runs with no call written: what a type defines for an operator, a conversion, reading a member or leaving scope, and what a module runs when the function imports it. It is a claim about one function, not about a system.

**Tier 2 (Semantic)** — AI evaluates whether matched code actually implements the control's intent. Supports OpenAI, Anthropic, and Ollama (local).

**Sufficiency** — evaluated server-side: do all assertions collectively cover every aspect of the control?

## Formal Verification

The verification pipeline is formally verified using TLA+ specifications with independent model checking (TLC), exhaustive state exploration, and cross-checks against the real code. Key guarantees: all error paths fail-closed (no silent PASS), and LLM semantic checks can never override mechanical verification failures.

See [`formal/README.md`](formal/README.md) for the full methodology, invariants, and verification chain.

## Development

```bash
git clone https://github.com/Mipiti/mipiti-verify.git
cd mipiti-verify
pip install -e ".[dev]"
python -m pytest -v
```

### Updating dependencies

After changing dependencies in `pyproject.toml`, regenerate the lockfiles:

```bash
pip install uv
python lock-deps.py
```

This produces `requirements.lock` and `requirements-all.lock` with SHA-256 hashes. Commit them alongside `pyproject.toml` changes.

The parsers are pinned in `src/mipiti_verify/languages/parsers.json`. `python scripts/pin_parsers.py <version>` rewrites it for one release of the grammar archives; compare each archive's SHA-256 it prints with the digest the release page shows before committing.

## License

Proprietary. Copyright (c) 2026 Mipiti, Inc. All rights reserved. See [LICENSE](LICENSE) for details.
