#!/bin/sh
# Final runs of every experiment and baseline benchmark, one after another (nothing in parallel,
# so the timings are not disturbed), with the final release binaries. Run from the project root:
#   cargo build --release --workspace && sh results/final_runs.sh
# Each step writes results/<name>/ and a log results/final_logs/<step>.log; a step that fails is
# reported and the next one still runs.
# Timing steps need mains power and a CPU at full speed: on the laptop of these results a battery
# episode left the CPU capped on mains power for hours, so the final runs (results/final_logs/steps.txt,
# part G2) checked the CPU before and during every timing step and repeated a step that ran capped.
set -u
B=target/release
L=results/final_logs
mkdir -p "$L"
step() {
  name=$1; shift
  start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  echo "== $name: $* (start $start)" | tee -a "$L/steps.txt"
  if "$@" > "$L/$name.log" 2>&1; then status=ok; else status="FAILED (exit $?)"; fi
  echo "   $name: $status (end $(date -u +%Y-%m-%dT%H:%M:%SZ))" | tee -a "$L/steps.txt"
}
: > "$L/steps.txt"
step stress       $B/ospfag-exp stress
step stress_areas $B/ospfag-exp stress --areas
step stress_all_routers $B/ospfag-exp stress --all-routers
step stress_areas_all_routers $B/ospfag-exp stress --areas --all-routers
step ladder       $B/ospfag-exp ladder
step criticality  $B/ospfag-exp criticality
step scaling      $B/ospfag-exp scaling
step realmaps     $B/ospfag-exp realmaps
step synthetic    $B/ospfag-exp realmaps --inputs inputs/synthetic --out synthetic
step visibility   $B/ospfag-exp visibility
step sensitivity  $B/ospfag-exp sensitivity
step exact        $B/ospfag-exp exact
step multilie     $B/ospfag-exp multilie
step multilie3    $B/ospfag-exp multilie --max-lies 3 --sizes 4
step stateful     $B/ospfag-exp stateful
step minlie       $B/ospfag-exp minlie
step prepared     $B/ospfag-exp prepared
step crossover    $B/ospfag-exp crossover
step scale        $B/ospfag-exp scale
step bl6          $B/ospfag-exp bl6
step bl_networkit $B/bl-networkit bench
step bl_ddflow    $B/bl-ddflow bench --sizes 4,8,16,32,64,128 --seeds 5 --events 40 --repeat 3
step bl_ddflow_max $B/bl-ddflow bench --sem max --sizes 4,8,16,32,64,128 --seeds 5 --events 40 --repeat 3 --out results/bl_ddflow/max
step bl_ddflow_lies $B/bl-ddflow lies
step bl_ddflow_lies_max $B/bl-ddflow lies --sem max
step bl_mulval    $B/bl-mulval bench --reps 3 --ladder-max-hosts 300
step bl_mulval_summary $B/bl-mulval summary
step bl_batfish   $B/bl-batfish run
# BL8 (DNA): build its image first (docker build -t ospfag-dna:1 baselines/dna); see baselines/dna/README.md
step bl8          $B/bl-batfish dna
step plots        $B/ospfag-exp plots
step report       $B/ospfag-exp report
echo "== all steps done $(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "$L/steps.txt"
