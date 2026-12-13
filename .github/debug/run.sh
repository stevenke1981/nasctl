#!/bin/bash
# Temporary: run.sh SHELL SCRIPT SECS MODE
here=$(mktemp -d); stage=$(cd "$here" && pwd -P)/stage; mkdir "$stage"
printf '%s' "$2" > "$stage/up.sh"
python3 "$(dirname "$0")/gen.py" "$1" "$stage" "$2" "$3" "$here/trace.txt" "$4" > "$here/task.sh"
"$1" "$here/task.sh" &
pid=$!
for i in $(seq 1 80); do [ -s "$stage/res/result" ] && break; sleep 0.5; done
sleep 0.5
echo "=== $1 $4: $2"; cat -A "$stage/res/result"; rm -rf "$stage/res"
wait $pid
echo "--- trace"; cat "$here/trace.txt"
