#!/bin/bash
# run_mulval.sh NAME [GRAPH_GEN_OPTIONS...]
#   Reads one MulVAL input file on stdin, runs MulVAL's standard pipeline on it
#   (graph_gen.sh input.P -l: XSB reasoning, attack_graph, CSV and AttackGraph.xml) in /tmp/runs/NAME,
#   and prints the exit code and wall-clock times measured inside the container, in microseconds:
#     rc=N  total_us=N  xsb_us=N  java_us=N
#   total_us is the whole graph_gen.sh run. xsb_us (both XSB calls) and java_us (XMLConstructor)
#   come from the timing wrappers in /opt/ospfag/wrap; the rest is attack_graph, grep and sh.
set -u
name=${1:?usage: run_mulval.sh NAME}
shift
d=/tmp/runs/$name
rm -rf "$d" && mkdir -p "$d" && cd "$d" || exit 9
cat > input.P
export OSPFAG_STAGE_LOG="$d/stages.log"
: > "$OSPFAG_STAGE_LOG"
t0=$(date +%s%N)
graph_gen.sh input.P -l "$@" > graph_gen.log 2>&1
rc=$?
t1=$(date +%s%N)
echo "rc=$rc"
echo "total_us=$(( (t1 - t0) / 1000 ))"
awk '{s[$1] += $2} END {print "xsb_us=" (s["xsb"] + 0); print "java_us=" (s["java"] + 0)}' "$OSPFAG_STAGE_LOG"
# drop the intermediates graph_gen.sh regenerates on every run (rule-file copy, compiled scripts)
rm -f environment.P environment.xwam run.xwam running_rules.P translated_rules.P dynamic_decl.gen
