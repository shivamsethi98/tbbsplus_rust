#!/usr/bin/env bash
# Full RTBBS+ system demo (tbbsplus_rust): Anvil chain + TTP setup + 3 issuers + openers + SP + client,
# each in its own tmux pane (replaces scripts/07_run_all.sh, which needs gnome-terminal).
# Do a dry run the day before: the first `cargo run` of each binary compiles for several minutes.
set -euo pipefail
cd "${TB_REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
command -v tmux >/dev/null || { echo "install tmux (sudo pacman -S tmux)"; exit 1; }
S=rtbbs
tmux kill-session -t $S 2>/dev/null || true
tmux new-session -d -s $S -n chain "anvil --hardfork prague -p 8545"
sleep 3
MARK=$(mktemp); tmux new-window -t $S -n setup "bash scripts/01_ttp_setup.sh THRESHOLD=3 TOTAL=3 CRED_NAME=ANON_CRED MESSAGE_COUNT=5; echo; echo 'setup done - switch windows with Ctrl-b n'; exec bash"
echo "Waiting for setup (.runtime.env)..."; for i in $(seq 1 120); do [ .runtime.env -nt "$MARK" ] && break; sleep 2; done
tmux new-window -t $S -n parties "bash scripts/02_start_issuers.sh"
tmux split-window -t $S:parties -v "bash scripts/03_start_opener_aggregator.sh"
tmux split-window -t $S:parties -v "bash scripts/04_start_threshold_openers.sh"
tmux split-window -t $S:parties -v "SP_AUTO_OPEN=true SP_AUTO_REVOKE=true bash scripts/06_run_service_provider.sh"
tmux select-layout -t $S:parties even-vertical
tmux new-window -t $S -n client "sleep 20; bash scripts/05_run_user.sh; exec bash"
tmux attach -t $S
