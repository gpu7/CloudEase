#!/bin/sh
# Restore hosted state, keep a backup running, and stop without dropping the
# last copy. A local python controlplane.py does not use this script.
set -eu

python -c "import controlstate; controlstate.restore()"

python -c "import controlstate; controlstate.watch()" &
watcher=$!

python controlplane.py &
app=$!

shutdown() {
    kill "$app" 2>/dev/null || true
    wait "$app" 2>/dev/null || true
    kill "$watcher" 2>/dev/null || true
    wait "$watcher" 2>/dev/null || true
    python -c "import controlstate; controlstate.backup()" || true
    exit 0
}

trap shutdown TERM INT
wait "$app"
code=$?
kill "$watcher" 2>/dev/null || true
wait "$watcher" 2>/dev/null || true
python -c "import controlstate; controlstate.backup()" || true
exit "$code"
