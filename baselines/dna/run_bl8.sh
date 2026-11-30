#!/bin/sh
# Runs inside the image ospfag-dna:1 (baselines/dna/Dockerfile), with the project mounted at /work.
#   sh /work/baselines/dna/run_bl8.sh NAME...
# For each network NAME: DNA on /work/results/bl_batfish/snapshots/NAME/base, output in
# /work/results/bl8/raw/NAME (see Bl8.java), log in /work/results/bl8/logs/NAME.log.
set -u
LIB=/opt/dna/projects/dp-generator/routing_ddlog
JAR=/opt/dna/projects/dna/target/dna-0.1.0.jar
mkdir -p /tmp/bl8 /work/results/bl8/raw /work/results/bl8/logs
javac -cp "$JAR" -d /tmp/bl8 /work/baselines/dna/Bl8.java || exit 1
for n in "$@"; do
  rm -rf "/work/results/bl8/raw/$n" "/tmp/w/$n"
  mkdir -p "/tmp/w/$n"
  cd "/tmp/w/$n"
  start=$(date +%s.%N)
  timeout "${BL8_TIMEOUT:-1800}" java -Djava.library.path="$LIB" -cp "/tmp/bl8:$JAR" org.ants.exp.Bl8 \
    "/work/results/bl_batfish/snapshots/$n/base" "/work/results/bl8/raw/$n" > "/work/results/bl8/logs/$n.log" 2>&1
  s=$?
  end=$(date +%s.%N)
  echo "$n exit $s wall_s $(awk "BEGIN{print $end - $start}")"
done
