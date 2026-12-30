#!/bin/bash
set -euo pipefail

# In a GitHub Actions container action, the runner overrides HOME to
# /github/home, owned by the runner uid — which the non-root `verifier` user
# can't write to. That breaks the Sigstore TUF cache (~/.cache), so signing
# fails and attestations are silently dropped. Point HOME back at our own
# writable home so the cache (and any HOME-based state) works.
export HOME=/home/verifier

# Attestations are written under the project root by default. The checkout
# belongs to the runner's uid, which the `verifier` user often cannot write
# to, and a directory another job's attestations were downloaded into exists
# but belongs to that uid too. Where the directory is not writable, write and
# read attestations from the container's own home instead, holding a copy of
# every attestation already in the checkout's directory, so those are read
# as well. The attest and the verify step of this job read the same
# variable, so nothing else needs to change.
if [ -z "${MIPITI_ATTESTATION_DIR:-}" ]; then
  checkout_attestations="${INPUT_PROJECT_ROOT:-.}/.mipiti/attestations"
  if ! { mkdir -p "$checkout_attestations" 2>/dev/null && [ -w "$checkout_attestations" ]; }; then
    export MIPITI_ATTESTATION_DIR=/home/verifier/attestations
    mkdir -p "$MIPITI_ATTESTATION_DIR"
    if [ -d "$checkout_attestations" ]; then
      # Regular files only: a link would name content outside the directory.
      find "$checkout_attestations" -maxdepth 1 -type f -name '*.json' \
        -exec cp -- {} "$MIPITI_ATTESTATION_DIR/" \;
    fi
    echo "::notice::.mipiti/attestations is not writable in this checkout; attestations are kept in $MIPITI_ATTESTATION_DIR for this job, with a copy of those already in the checkout"
  fi
fi

# What opens the repository's path key, for every command below. In the
# environment they read it from, never on a command line.
if [ -n "${INPUT_CI_KEY:-}" ]; then
  export MIPITI_CI_KEY="$INPUT_CI_KEY"
fi

# A test result becomes evidence by being recorded from the report your own
# test step produced. Done here so using the action is a single step: the
# alternative would be installing the CLI separately just to run one command.
# This reads the report; it does not run tests.
if [ -n "$INPUT_JUNIT_REPORT" ]; then
  for report in $INPUT_JUNIT_REPORT; do
    # Accept a path relative to project-root (the natural way to write it) or
    # one that already resolves as given. A plain `[ -f x ] && y=z` would abort
    # the script under `set -e` whenever the first location misses, so the
    # branch is explicit.
    if [ -f "$INPUT_PROJECT_ROOT/$report" ]; then
      resolved="$INPUT_PROJECT_ROOT/$report"
    elif [ -f "$report" ]; then
      resolved="$report"
    else
      echo "::error::junit-report '$report' not found. Point it at the report your test step wrote, relative to project-root."
      exit 1
    fi
    ATTEST_ARGS=("attest-tests" "--junit" "$resolved" "--project-root" "$INPUT_PROJECT_ROOT")
    if [ -n "$INPUT_ATTESTATION_ENV" ]; then
      ATTEST_ARGS+=("--env" "$INPUT_ATTESTATION_ENV")
    fi
    # Coverage with contexts, so each test records what it reached. Same
    # resolution as the report: relative to project-root first.
    if [ -n "${INPUT_COVERAGE_REPORT:-}" ]; then
      if [ -f "$INPUT_PROJECT_ROOT/$INPUT_COVERAGE_REPORT" ]; then
        ATTEST_ARGS+=("--coverage" "$INPUT_PROJECT_ROOT/$INPUT_COVERAGE_REPORT")
      elif [ -f "$INPUT_COVERAGE_REPORT" ]; then
        ATTEST_ARGS+=("--coverage" "$INPUT_COVERAGE_REPORT")
      else
        echo "::error::coverage-report '$INPUT_COVERAGE_REPORT' not found. Point it at the JSON that 'coverage json --show-contexts' wrote, relative to project-root."
        exit 1
      fi
    fi
    if [ -n "$INPUT_ATTESTATION_SIGNING_KEY" ]; then
      # In the environment, never on the command line: it may be PEM text.
      export MIPITI_ATTESTATION_KEY="$INPUT_ATTESTATION_SIGNING_KEY"
    fi
    if [ -n "$INPUT_SIGSTORE_TUF_URL" ]; then
      ATTEST_ARGS+=("--sigstore-tuf-url" "$INPUT_SIGSTORE_TUF_URL")
    fi
    if [ -n "$INPUT_SIGSTORE_TRUST_CONFIG" ]; then
      ATTEST_ARGS+=("--sigstore-trust-config" "$INPUT_SIGSTORE_TRUST_CONFIG")
    fi
    mipiti-verify "${ATTEST_ARGS[@]}"
  done
fi

# The action runs no test. This step holds the Mipiti API key, the tier-2
# provider key and any signing key it is given, and a test, or anything the
# test imports, could read each of them. attest-dependence and attest-reach
# run in a job of their own through the CLI, holding none of those keys, and
# this step verifies what that job signed (README: "Dependence and reach in a
# job of their own"). The two inputs stay declared so that a workflow setting
# one fails here instead of having the input ignored.
if [ -n "${INPUT_DEPENDENCE_PAIRS:-}" ] || [ -n "${INPUT_REACH_PAIRS:-}" ]; then
  echo "::error title=Tests run in their own job::The action does not run attest-dependence or attest-reach: this step holds your Mipiti API key and provider key, which a test could read. Run 'mipiti-verify attest-dependence' / 'attest-reach' in a job with no Mipiti or provider secrets, upload .mipiti/attestations as an artifact, and download it into the checkout before this step. See 'Dependence and reach in a job of their own' in the mipiti-verify README."
  exit 1
fi

ARGS=("run")

if [ -n "$INPUT_MODEL_ID" ]; then
  # Positional argument; appended behind "--" once every option is in
  # place, so the id is passed as an operand whatever it starts with.
  MODEL_ID="$INPUT_MODEL_ID"
elif [ "$INPUT_ALL" = "true" ]; then
  ARGS+=("--all")
else
  echo "::error::Provide model-id or set all: true"
  exit 1
fi

ARGS+=("--project-root" "$INPUT_PROJECT_ROOT")
ARGS+=("--output" "github")

if [ -n "$INPUT_TIER2_PROVIDER" ]; then
  ARGS+=("--tier2-provider" "$INPUT_TIER2_PROVIDER")
fi

if [ -n "$INPUT_TIER2_MODEL" ]; then
  ARGS+=("--tier2-model" "$INPUT_TIER2_MODEL")
fi

if [ -n "$INPUT_TIER2_CONSISTENCY_N" ]; then
  ARGS+=("--tier2-consistency-n" "$INPUT_TIER2_CONSISTENCY_N")
fi

# The provider key is handed only to the SDK of the provider selected:
# each SDK reads its own variable, and the one for a provider that is
# not in use has no reader in this process.
if [ -n "$INPUT_TIER2_API_KEY" ]; then
  case "$(printf '%s' "$INPUT_TIER2_PROVIDER" | tr '[:upper:]' '[:lower:]')" in
    openai)    export OPENAI_API_KEY="$INPUT_TIER2_API_KEY" ;;
    anthropic) export ANTHROPIC_API_KEY="$INPUT_TIER2_API_KEY" ;;
  esac
fi

if [ "$INPUT_REVERIFY" = "false" ]; then
  ARGS+=("--no-reverify")
fi

if [ "$INPUT_DRY_RUN" = "true" ]; then
  ARGS+=("--dry-run")
fi

if [ -n "$INPUT_CONCURRENCY" ] && [ "$INPUT_CONCURRENCY" != "1" ]; then
  ARGS+=("--concurrency" "$INPUT_CONCURRENCY")
fi

if [ -n "$INPUT_SCOPE_MAX_FILES" ]; then
  ARGS+=("--scope-max-files" "$INPUT_SCOPE_MAX_FILES")
fi

if [ -n "$INPUT_SCOPE_MAX_FILE_MIB" ]; then
  ARGS+=("--scope-max-file-mib" "$INPUT_SCOPE_MAX_FILE_MIB")
fi

if [ -n "$INPUT_SCOPE_MAX_TOTAL_MIB" ]; then
  ARGS+=("--scope-max-total-mib" "$INPUT_SCOPE_MAX_TOTAL_MIB")
fi

if [ -n "$INPUT_SIGSTORE_TUF_URL" ]; then
  ARGS+=("--sigstore-tuf-url" "$INPUT_SIGSTORE_TUF_URL")
fi

if [ -n "$INPUT_SIGSTORE_TRUST_CONFIG" ]; then
  ARGS+=("--sigstore-trust-config" "$INPUT_SIGSTORE_TRUST_CONFIG")
fi

# Key inputs travel in the environment the options read, never on the
# command line: an input may be the PEM text itself, which an argument would
# expose to anything that lists processes.
if [ -n "$INPUT_WORKSPACE_SIGNING_KEY" ]; then
  export MIPITI_WORKSPACE_SIGNING_KEY="$INPUT_WORKSPACE_SIGNING_KEY"
fi

if [ -n "${INPUT_WORKSPACE_PQ_SIGNING_KEY:-}" ]; then
  export MIPITI_WORKSPACE_PQ_SIGNING_KEY="$INPUT_WORKSPACE_PQ_SIGNING_KEY"
fi

if [ -n "$INPUT_SIGNING_PREFER" ] && [ "$INPUT_SIGNING_PREFER" != "sigstore" ]; then
  ARGS+=("--signing-prefer" "$INPUT_SIGNING_PREFER")
fi

if [ "$INPUT_REQUIRE_ATTESTATION" = "true" ]; then
  ARGS+=("--require-attestation")
elif [ "$INPUT_DRY_RUN" != "true" ] \
  && [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] \
  && [ -z "$INPUT_WORKSPACE_SIGNING_KEY" ] \
  && [ -z "${MIPITI_WORKSPACE_SIGNING_KEY:-}" ] \
  && [ -z "${MIPITI_CUSTOMER_SIGNING_KEY:-}" ]; then
  # No signer can be reached from this job: the runner exposes no OIDC
  # token (the job lacks `id-token: write`) and no signing key is
  # configured. The run still submits, unsigned, as it always has; the
  # annotation makes that visible in the job summary instead of only in
  # verbose output.
  echo "::warning title=Unsigned submission::No attestation signer is available (no OIDC token — grant 'id-token: write' — and no workspace-signing-key), so results are submitted unsigned. Set 'require-attestation: true' to fail the run instead."
fi

if [ -n "${MODEL_ID:-}" ]; then
  ARGS+=("--" "$MODEL_ID")
fi

set +e
mipiti-verify "${ARGS[@]}"
run_status=$?
set -e

# The code each model has not seen, reported for every run whatever its ref
# (on unless seen: false). The key travels in the environment the command
# reads, never on the command line; only keyed tokens and counts leave the
# job. It fails the step only where seen-fail asks it to.
if [ "${INPUT_SEEN:-true}" != "false" ]; then
  if [ -n "${INPUT_SEEN_KEY:-}" ]; then
    export MIPITI_SEEN_KEY="$INPUT_SEEN_KEY"
  fi
  SEEN_ARGS=("seen" "--project-root" "$INPUT_PROJECT_ROOT")
  if [ "$INPUT_DRY_RUN" != "true" ]; then
    SEEN_ARGS+=("--report")
  fi
  SEEN_FAILS=true
  case "${INPUT_SEEN_FAIL:-false}" in
    true) SEEN_ARGS+=("--fail") ;;
    low|medium|high|critical) SEEN_ARGS+=("--fail-tier" "$INPUT_SEEN_FAIL") ;;
    *) SEEN_FAILS=false ;;
  esac
  if [ -n "${MODEL_ID:-}" ]; then
    SEEN_ARGS+=("--" "$MODEL_ID")
  else
    SEEN_ARGS+=("--all")
  fi
  set +e
  mipiti-verify "${SEEN_ARGS[@]}"
  seen_status=$?
  set -e
  if [ "$seen_status" -ne 0 ]; then
    if [ "$SEEN_FAILS" = "true" ]; then
      echo "::error title=Code the model has not seen::The seen check found code no review covers, or could not run. Review it against the model and report it seen, or see the log."
      [ "$run_status" -ne 0 ] || run_status=$seen_status
    else
      echo "::warning title=Code the model has not seen::The seen check found code no review covers, or could not run (see the log). Set seen-fail: true to fail the step on it."
    fi
  fi
fi

exit "$run_status"
