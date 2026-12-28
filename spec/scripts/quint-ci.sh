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
  die 'Usage: quint-ci.sh models --json | tlc-cells --json | typecheck | test | sim | sim-deep | mutants | transitions [--check | MODEL] | tlc MODEL {safety|liveness} [--full | --pass LABEL] | tlc worker legacy'
}

shopt -s nullglob
models=()
for dir in */; do
  model=${dir%/}
  [[ "$model" != node_modules && "$model" != out && -f "$model/$model.qnt" ]] || continue
  [[ "$model" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "Invalid Quint model name: $model"
  models+=("$model")
done

require_model() {
  local model
  for model in "${models[@]}"; do
    [[ "$model" != "$1" ]] || return 0
  done
  die "Unknown Quint model: $1"
}

# Each TLC route names a file stem, a main module, and an optional log suffix.
declare -Ar tlc_routes=(
  [dispatch/safety]=induction:dispatch_induction
  [dispatch/liveness]=progress:dispatch_progress
  [publish/safety]='components:publish_sign_tlc:sign induction:publish_induction:pub'
  [publish/liveness]='progress:publish_progress:pub components:publish_sign_live:sign'
  [publish/full]=publish:publish_tlc:full
  [worker/safety]=worker:worker_safety
  [worker/liveness]=worker:worker_live
  [worker/legacy]=worker:worker_old_live
  [yocto/safety]='yocto:yocto_tlc:mixed yocto:yocto_batch_tlc:batch yocto:yocto_precise_tlc:precise'
)

read_tlc_targets() {
  local model=$1 route=$2
  read -r -a "$3" <<< "${tlc_routes[$model/$route]:-$model:${model}_tlc}"
}

list_tlc_cells() {
  local model property target label
  local -a cells
  {
    for model in "${models[@]}"; do
      for property in safety liveness; do
        read_tlc_targets "$model" "$property" cells
        for target in "${cells[@]}"; do
          IFS=: read -r _ _ label <<< "$target"
          printf '%s\t%s\t%s\n' "$model" "$property" "$label"
        done
      done
    done
  } | jq -Rnc '[inputs | split("\t") | {model: .[0], property: .[1], pass: .[2]}]'
}

command=${1:-}
(( $# > 0 )) || usage
shift
case "$command" in
  models)
    [[ $# == 1 && $1 == --json ]] || usage
    jq -cn '$ARGS.positional' --args "${models[@]}"
    exit
    ;;
  tlc-cells)
    [[ $# == 1 && $1 == --json ]] || usage
    list_tlc_cells
    exit
    ;;
esac

(( ${#models[@]} > 0 )) || die 'No Quint models found'
[[ -x "$quint" ]] || die 'Install the pinned Quint CLI first: (cd spec && npm ci --ignore-scripts)'
# shellcheck source=/dev/null
source ../.github/verify-tools.env
export QUINT_HOME=${QUINT_HOME:-$HOME/.quint}

require_evaluator() {
  [[ -x "$QUINT_HOME/rust-evaluator-v$QUINT_EVALUATOR_VERSION/quint_evaluator" ]] \
    || die "Install the pinned Rust evaluator v$QUINT_EVALUATOR_VERSION in $QUINT_HOME (see spec/README.md)"
}

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# M1 safety checks concrete writes against its liveness relation.
declare -Ar projection_routes=(
  [dispatch]=induction:dispatch_induction
  [publish]=components:publish_projection
)

simulate() {
  local model=$1 samples=$2 seed=$3 trace="out/$1/$command.itf.json"
  local -a depth=()
  # Yocto settles and replans between waves; cover several generations.
  if [[ "$model" == yocto ]]; then depth=(--max-steps 60); fi
  mkdir -p -- "$(dirname -- "$trace")"
  rm -f -- "$trace"
  printf '%s: samples=%s seed=%s\n' "$model" "$samples" "$seed"
  "$quint" run "$model/$model.qnt" --main "${model}_sim" --backend rust \
    --invariants safety --max-samples "$samples" --seed "$seed" --n-threads 4 \
    "${depth[@]}" --out-itf "$trace"
  rm -f -- "$trace"
}

simulate_projection() {
  local model=$1 samples=$2 seed=$3 file main
  local route=${projection_routes[$model]-}
  [[ -n "$route" ]] || return 0
  IFS=: read -r file main <<< "$route"
  "$quint" run "$model/$file.qnt" --main "$main" --backend rust \
    --init traceInit --step traceStep --invariants safety \
    --max-samples "$samples" --seed "$seed" --n-threads 4 --verbosity 1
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
    # A stale Flip after two imports, two publishes and GC needs 35 steps.
    if "$quint" run "$model/$model.qnt" --main "$mutant" --backend rust \
      --invariants safety --max-steps 40 --max-samples 5000 --seed 0x5eed57 --n-threads 4 \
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

tlc_pass() {
  local model=$1 property=$2 input=$3 main=$4 label=$5 aggregate=$6 status=0
  local log="out/$model/tlc-$property${label:+-$label}.log"
  local -a properties logs=("$log")
  case "$property" in
    safety) properties=(--invariants safety --search-observations) ;;
    liveness|legacy) properties=(--no-invariant --temporal liveness) ;;
    *) usage ;;
  esac
  : > "$log" || return
  if [[ -n "$aggregate" ]]; then logs+=("$aggregate"); fi
  # Verbosity 3 retains TLC's native counterexamples and state counts. The
  # TLC backend does not emit ITF; --out would suppress even the raw log.
  {
    printf '### %s / %s\n' "$main" "$property"
    "$quint" verify "$input" --main "$main" --backend tlc \
      --apalache-version "$APALACHE_VERSION" --tlc-config tlc.json \
      --verbosity 3 "${properties[@]}"
  } 2>&1 | tee -a "${logs[@]}" || status=$?
  # Require native completion of the property pass, not just a zero exit.
  # Later searches may intentionally violate negated observations, but each
  # observation must be witnessed.
  if [[ "$property" == legacy ]]; then
    # A failing translation or timed-out TLC is not a killed mutant. Require
    # a native temporal violation and a cycle, not a finite safety trace.
    if (( status == 1 )) && awk '
      /^Error: Temporal propert.* (was|were|is|are) violated/ { violation = 1 }
      /Back to state [0-9]+|^[[:space:]]*State [0-9]+: Stuttering/ { cycle = 1 }
      END { exit !(violation && cycle) }
    ' "$log"; then
      printf '%s\n' "$main: reproduced the legacy temporal counterexample"
      status=0
    else
      printf '%s\n' "$main: expected a native temporal counterexample (exit $status)" >&2
      status=1
    fi
  elif (( status == 0 )) && ! awk '
    /^Model checking completed\. No error has been found\./ && !concluded { proved = 1 }
    /^[[:space:]]*\[ok\] No violation found/ { concluded = 1 }
    /was not observed/ { missed = 1 }
    END { exit !(proved && concluded && !missed) }
  ' "$log"; then
    printf '%s\n' "$main: TLC did not report a completed property check with all observations witnessed" >&2
    status=1
  fi
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      printf "### Quint TLC: \`%s\` / \`%s\`\n\nExit status: %s\n\n\`\`\`text\n" "$main" "$property" "$status"
      awk '
        /^\[TLC\] Searching for observations:/ { searching = 1 }
        / states generated, .* distinct states found/ && !searching { counts = $0 }
        /^Finished (checking temporal properties )?in / && !searching { print }
        /^[[:space:]]*\[(ok|violation|failure|warning)\]|^\[TLC\] Searching for observations:|^Observations:| was (not )?observed$/ { print }
        END { if (counts) print counts }
      ' "$log"
      printf '```\n'
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  return "$status"
}

check_tlc() {
  local model=$1 property=$2 route=$2
  local dist="$QUINT_HOME/apalache-dist-$APALACHE_VERSION/apalache"
  local java_settings target file main label aggregate=
  local -a targets
  [[ "$property" == safety || "$property" == liveness ||
     ( "$model" == worker && "$property" == legacy && $# == 2 ) ]] || usage
  case $# in
    2) ;;
    3) [[ "$model" == publish && $3 == --full ]] || usage; route=full ;;
    4) [[ $3 == --pass && -n "$4" ]] || usage ;;
    *) usage ;;
  esac
  read_tlc_targets "$model" "$route" targets
  if (( $# == 4 )); then
    local selected=
    for target in "${targets[@]}"; do
      [[ "$target" == *:*:"$4" ]] && selected=$target
    done
    [[ -n "$selected" ]] || die "Unknown TLC pass for $model/$property: $4"
    targets=("$selected")
  fi

  [[ -x "$dist/bin/apalache-mc" && -f "$dist/lib/apalache.jar" ]] \
    || die "Install the pinned Apalache v$APALACHE_VERSION in $QUINT_HOME (see spec/README.md)"
  java_settings=$(java -XshowSettings:properties -version 2>&1) \
    || die "TLC requires Java $JAVA_VERSION on PATH"
  grep -Eq "^[[:space:]]*java\\.specification\\.version = $JAVA_VERSION$" <<< "$java_settings" \
    || die "TLC requires Java $JAVA_VERSION on PATH"

  mkdir -p -- "out/$model"
  # Local multi-pass runs also retain the combined log.
  if (( ${#targets[@]} > 1 )); then
    aggregate="out/$model/tlc-$property.log"
    : > "$aggregate"
  fi
  for target in "${targets[@]}"; do
    IFS=: read -r file main label <<< "$target"
    tlc_pass "$model" "$property" "$model/$file.qnt" "$main" "$label" "$aggregate" || return
  done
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
          simulate_projection "$model" 5000 0x5eed57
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
    (( $# >= 2 )) || usage
    require_model "$1"
    check_tlc "$@"
    ;;
  *) usage ;;
esac
