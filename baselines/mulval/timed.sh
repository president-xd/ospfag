#!/bin/bash
# Timing wrapper, installed as /opt/ospfag/wrap/xsb and /opt/ospfag/wrap/java (first on PATH).
# Runs the real program unchanged and appends "<name> <microseconds>" to $OSPFAG_STAGE_LOG.
me=$(basename "$0")
case "$me" in
  xsb) real=/opt/XSB/bin/xsb ;;
  java) real=/usr/bin/java ;;
  *) echo "timed.sh: unknown program $me" >&2; exit 127 ;;
esac
t0=$(date +%s%N)
"$real" "$@"
rc=$?
t1=$(date +%s%N)
if [ -n "${OSPFAG_STAGE_LOG:-}" ]; then
  echo "$me $(( (t1 - t0) / 1000 ))" >> "$OSPFAG_STAGE_LOG"
fi
exit $rc
