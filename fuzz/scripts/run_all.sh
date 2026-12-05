#!/usr/bin/env bash
# Runs every fuzz target for ${FUZZ_SECONDS:-60}s, one at a time, at low priority.
# Usage: fuzz/scripts/run_all.sh [target...]
set -uo pipefail
cd "$(dirname "$0")/.."
secs="${FUZZ_SECONDS:-60}"
targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  mapfile -t targets < <(cargo +nightly fuzz list)
fi
status=0
for t in "${targets[@]}"; do
  mkdir -p "corpus/$t"
  if nice -n 19 ionice -c3 cargo +nightly fuzz run -O "$t" "corpus/$t" -- \
      -max_total_time="$secs" -rss_limit_mb=2048 -timeout=10 -print_final_stats=1 \
      > "artifacts-$t.log" 2>&1; then
    echo "PASS $t $(grep -E '^stat::number_of_executed_units' "artifacts-$t.log" | awk '{print $2}') execs"
  else
    echo "FAIL $t (see fuzz/artifacts-$t.log)"
    status=1
  fi
done
exit $status
