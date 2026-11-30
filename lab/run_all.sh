#!/bin/sh
# Every lab run of results/lab/ (Rust driver; stateful routers with the default --conntrack strict), in order; console logs go to results/lab/<net>_console.log.
# Run from the project root in Git Bash after:
#   CARGO_TARGET_DIR=target/lab cargo build --release -p ospfag-lab
set -e
LAB=target/lab/release/ospfag-lab.exe
OUT=results/lab
mkdir -p "$OUT"

$LAB run inputs/lab/stateful_example.json --runs 3 \
  --scenario baseline --scenario "cost R1 R4 20" --scenario "cost R1 R2 1" > "$OUT/stateful_example_console.log" 2>&1

$LAB run inputs/worked_example_ii.json --runs 3 \
  --scenario baseline --scenario "cost R1 R3 1" --scenario "fail R2 R3" --scenario "withdraw R1 R2" \
  --scenario "prefix R1 dc" --scenario "prefix R1 office" > "$OUT/worked_example_ii_console.log" 2>&1
$LAB run inputs/worked_example_ii.json --runs 1 --internal > "$OUT/worked_example_ii_internal_console.log" 2>&1 || true

target/release/ospfag.exe generate --seed 3 --access 12 --acl-mode planted -o inputs/lab/pilot_s3_a12_planted.json
mkdir -p "$OUT/pilot_s3_a12_planted"
$LAB stats --out "$OUT/pilot_s3_a12_planted/vm_before.json"   # Docker VM memory with no lab running
$LAB run inputs/lab/pilot_s3_a12_planted.json --runs 3 --stats \
  --scenario baseline --scenario "prefix A7 dc2" > "$OUT/pilot_s3_a12_planted_console.log" 2>&1

# Lie, then stop lying (retreat), on FRR
$LAB run inputs/worked_example_ii.json --runs 3   --scenario "prefix R1 dc; retreat" --scenario "cost R1 R3 1; retreat" > "$OUT/worked_example_ii_retreat_console.log" 2>&1
$LAB run inputs/lab/pilot_s3_a12_planted.json --runs 3   --scenario "prefix A7 dc2; retreat" > "$OUT/pilot_s3_a12_planted_retreat_console.log" 2>&1

# The same checks with BIRD 2 routers, and with FRR and BIRD routers alternating in one network
for IMPL in bird mixed; do
  $LAB run inputs/lab/stateful_example.json --runs 3 --router-impl $IMPL     --scenario baseline --scenario "cost R1 R4 20" --scenario "cost R1 R2 1" > "$OUT/stateful_example_${IMPL}_console.log" 2>&1
  $LAB run inputs/worked_example_ii.json --runs 3 --router-impl $IMPL     --scenario baseline --scenario "cost R1 R3 1" --scenario "fail R2 R3" --scenario "withdraw R1 R2"     --scenario "prefix R1 dc" --scenario "prefix R1 office" --scenario "prefix R1 dc; retreat" --scenario "cost R1 R3 1; retreat"     > "$OUT/worked_example_ii_${IMPL}_console.log" 2>&1
  $LAB run inputs/lab/pilot_s3_a12_planted.json --runs 3 --router-impl $IMPL     --scenario baseline --scenario "prefix A7 dc2" --scenario "prefix A7 dc2; retreat" > "$OUT/pilot_s3_a12_planted_${IMPL}_console.log" 2>&1
done

# Several OSPF areas (generate --seed 3 --access 8 --acl-mode planted --areas): FRR, BIRD and mixed
for IMPL in frr bird mixed; do
  SUF=$([ $IMPL = frr ] && echo "" || echo "_$IMPL")
  $LAB run inputs/lab/areas_s3_a8_planted.json --runs 1 --router-impl $IMPL --scenario baseline --scenario "cost D2 A1 5"     --scenario "fail A1 D1" --scenario "fail D1 C2" --scenario "withdraw D2 C4" --scenario "prefix A5 dc1"     --scenario "prefix D1 office7" --scenario "prefix A5 dc1; retreat" > "$OUT/areas_s3_a8_planted${SUF}_console.log" 2>&1
done
# The multi-area network of the Batfish corpus where Batfish differs from the model (see baselines/batfish/README.md)
for IMPL in frr bird; do
  $LAB run inputs/lab/gen_a4_planted_s1_areas.json --runs 1 --router-impl $IMPL --scenario baseline --scenario "fail A3 D2"     --scenario "cost A1 D1 1" > "$OUT/gen_a4_planted_s1_areas_${IMPL}_console.log" 2>&1
done
# The multi-area network of the Batfish corpus on which Batfish's OSPF does not converge, with the Batfish changes
for IMPL in frr bird; do
  $LAB run inputs/lab/gen_a16_planted_s1_areas.json --runs 1 --router-impl $IMPL --scenario baseline --scenario "fail C1 C2"     --scenario "fail A7 D4" --scenario "cost A3 D4 1" --scenario "cost D3 A11 54" --scenario "withdraw D4 C2"     --scenario "prefix D3 office9" > "$OUT/gen_a16_planted_s1_areas_${IMPL}_console.log" 2>&1
done
# A real exploit (CVE-2021-41773, official httpd:2.4.49 image) and a pivot from the compromised server
for IMPL in frr bird mixed; do
  $LAB exploit inputs/versions_example_cves.json --router-impl $IMPL > "$OUT/versions_example_cves_exploit_${IMPL}_console.log" 2>&1
done

$LAB teardown
$LAB stats --out "$OUT/pilot_s3_a12_planted/vm_after.json"    # and again after the last teardown
docker ps -a --format '{{.Names}}' | grep '^ospfag-lab-' || echo "no ospfag-lab- containers"
docker network ls --format '{{.Name}}' | grep '^ospfag-lab-' || echo "no ospfag-lab- networks"
