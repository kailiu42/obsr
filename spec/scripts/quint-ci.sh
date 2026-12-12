#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export NO_COLOR=1

CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
quint=./node_modules/.bin/quint

die() {
  printf '%s\n' "$*" >&2
  exit 1
}

usage() {
  die 'Usage: quint-ci.sh models --json | typecheck | test | sim | sim-deep | mutants | transitions [--check | MODEL] | tlc MODEL safety|liveness'
}

shopt -s nullglob
models=()
for dir in */; do
  model=${dir%/}
  [[ "$model" != node_modules && "$model" != out && -f "$model/$model.qnt" ]] || continue
  [[ "$model" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "Invalid Quint model name: $model"
  models+=("$model")
done

command=${1:-}
(( $# > 0 )) || usage
shift
if [[ "$command" == models ]]; then
  [[ $# == 1 && $1 == --json ]] || usage
  jq -cn '$ARGS.positional' --args "${models[@]}"
  exit
fi

(( ${#models[@]} > 0 )) || die 'No Quint models found'
[[ -x "$quint" ]] || die 'Install the pinned Quint CLI first: (cd spec && npm ci --ignore-scripts)'
# shellcheck source=/dev/null
source ../.github/verify-tools.env
export QUINT_HOME=${QUINT_HOME:-$HOME/.quint}

require_model() {
  local model
  for model in "${models[@]}"; do
    [[ "$model" != "$1" ]] || return 0
  done
  die "Unknown Quint model: $1"
}

require_evaluator() {
  [[ -x "$QUINT_HOME/rust-evaluator-v$QUINT_EVALUATOR_VERSION/quint_evaluator" ]] \
    || die "Install the pinned Rust evaluator v$QUINT_EVALUATOR_VERSION in $QUINT_HOME (see spec/README.md)"
}

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

simulate() {
  local model=$1 samples=$2 seed=$3 trace="out/$1/$command.itf.json"
  mkdir -p -- "$(dirname -- "$trace")"
  rm -f -- "$trace"
  printf '%s: samples=%s seed=%s\n' "$model" "$samples" "$seed"
  "$quint" run "$model/$model.qnt" --main "${model}_sim" --backend rust \
    --invariants safety --max-samples "$samples" --seed "$seed" --n-threads 4 \
    --out-itf "$trace"
  rm -f -- "$trace"
}

check_mutants() {
  local model=$1 mutant mutants status report="$work/mutant.json" trace
  # Use the parser rather than matching declarations in comments or strings.
  "$quint" parse "$model/$model.qnt" --out "$work/parsed.json"
  mutants=$(jq -er --arg prefix "${model}_bug_" '
    [.modules[].name | select(startswith($prefix))] | sort
    | if length > 0 then .[] else error("no mutant modules found") end
  ' "$work/parsed.json")
  mkdir -p -- "out/$model"
  while IFS= read -r mutant; do
    trace="out/$model/$mutant.itf.json"
    rm -f -- "$report" "$trace"
    printf 'Checking mutant %s (seed=0x5eed57)\n' "$mutant"
    if "$quint" run "$model/$model.qnt" --main "$mutant" --backend rust \
      --invariants safety --max-samples 5000 --seed 0x5eed57 --n-threads 4 \
      --out "$report" --out-itf "$trace"; then
      die "Mutant $mutant survived simulation"
    else
      status=$?
    fi
    # Quint uses exit 1 for both violations and ordinary CLI/runtime errors.
    if [[ "$status" != 1 ]] || ! jq -e '
      .stage == "running" and .status == "violation" and .message == "Invariant violated"
      and .errors == [] and (.trace | type == "array" and length > 0)
    ' "$report" >/dev/null || ! jq -e '
      .["#meta"].status == "violation" and (.states | type == "array" and length > 0)
    ' "$trace" >/dev/null; then
      if [[ -s "$report" ]]; then jq -c '{stage, status, message, errors}' "$report" >&2; fi
      die "Mutant $mutant did not produce an invariant counterexample (exit $status)"
    fi
  done <<< "$mutants"
}

export_transitions() {
  local model=$1 trace="$work/$1.itf.json"
  "$quint" run "$model/$model.qnt" --main "${model}_export" --backend typescript \
    --seed 0x5eed57 --max-steps 0 --verbosity 0 --out-itf "$trace" >&2
  jq -ef scripts/itf-transitions.jq "$trace"
}

check_tlc() {
  local model=$1 property=$2 status=0
  local input="$1/$1.qnt" main="${1}_tlc"
  local base="out/$1/tlc-$2" dist="$QUINT_HOME/apalache-dist-$APALACHE_VERSION/apalache"
  local -a properties
  case "$property" in
    safety) properties=(--invariants safety --search-observations) ;;
    liveness) properties=(--no-invariant --temporal liveness) ;;
    *) usage ;;
  esac
  # M1 checks each concrete write against the same progress relation
  # that TLC uses to check liveness.
  case "$model/$property" in
    dispatch/safety) input=dispatch/induction.qnt; main=dispatch_induction ;;
    dispatch/liveness) input=dispatch/progress.qnt; main=dispatch_progress ;;
  esac
  [[ -x "$dist/bin/apalache-mc" && -f "$dist/lib/apalache.jar" ]] \
    || die "Install the pinned Apalache v$APALACHE_VERSION in $QUINT_HOME (see spec/README.md)"
  local java_settings
  java_settings=$(java -XshowSettings:properties -version 2>&1) \
    || die "TLC requires Java $JAVA_VERSION on PATH"
  grep -Eq "^[[:space:]]*java\\.specification\\.version = $JAVA_VERSION$" <<< "$java_settings" \
    || die "TLC requires Java $JAVA_VERSION on PATH"

  mkdir -p -- "out/$model"
  # Verbosity 3 retains TLC's native counterexamples and state counts. The
  # TLC backend does not emit ITF; --out would suppress even the raw log.
  "$quint" verify "$input" --main "$main" --backend tlc \
    --apalache-version "$APALACHE_VERSION" --tlc-config tlc.json \
    --verbosity 3 "${properties[@]}" \
    2>&1 | tee "$base.log" || status=$?
  # Require native completion of the property pass, not just a zero exit.
  # Later searches may intentionally violate negated observations.
  if (( status == 0 )) && ! awk '
    /^Model checking completed\. No error has been found\./ { proved = 1 }
    /^[[:space:]]*\[ok\] No violation found/ { concluded = 1; exit }
    END { exit !(proved && concluded) }
  ' "$base.log"; then
    printf '%s\n' 'TLC did not report a completed property check' >&2
    status=1
  fi
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      printf "### Quint TLC: \`%s\` / \`%s\`\n\nExit status: %s\n\n\`\`\`text\n" "$model" "$property" "$status"
      awk '
        /^\[TLC\] Searching for observations:/ { searching = 1 }
        / states generated, .* distinct states found/ && !searching { counts = $0 }
        /^[[:space:]]*\[(ok|violation|failure|warning)\]|^\[TLC\] Searching for observations:|^Observations:| was (not )?observed$/ { print }
        END { if (counts) print counts }
      ' "$base.log"
      printf '```\n'
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  return "$status"
}

case "$command" in
  typecheck|test|sim|sim-deep|mutants)
    [[ $# == 0 ]] || usage
    case "$command" in sim|sim-deep|mutants) require_evaluator ;; esac
    for model in "${models[@]}"; do
      case "$command" in
        typecheck)
          for input in "$model"/*.qnt; do
            "$quint" typecheck "$input"
          done
          ;;
        test) "$quint" test "$model/${model}_test.qnt" --backend typescript ;;
        sim)
          simulate "$model" 5000 0x5eed57
          if [[ "$model" == dispatch ]]; then
            "$quint" run dispatch/induction.qnt --main dispatch_induction --backend rust \
              --init traceInit --step traceStep --invariants safety \
              --max-samples 5000 --seed 0x5eed57 --n-threads 4 --verbosity 1
          fi
          ;;
        sim-deep)
          seed="0x$(od -An -N8 -tx1 /dev/urandom | tr -d '[:space:]')"
          simulate "$model" 100000 "$seed"
          ;;
        mutants) check_mutants "$model" ;;
      esac
    done
    ;;
  transitions)
    (( $# <= 1 )) || usage
    if [[ "${1:-}" == --check ]]; then
      for model in "${models[@]}"; do
        export_transitions "$model" > "$work/transitions.json"
        diff -u "$model/transitions.json" "$work/transitions.json"
      done
    else
      if (( $# == 0 && ${#models[@]} != 1 )); then
        die 'Specify a model to export when more than one is present'
      fi
      model=${1:-${models[0]}}
      require_model "$model"
      export_transitions "$model"
    fi
    ;;
  tlc)
    [[ $# == 2 ]] || usage
    require_model "$1"
    check_tlc "$1" "$2"
    ;;
  *) usage ;;
esac
