#!/bin/bash
# Interactive test for a signed build running as the local Paprika agent.
# Uses a disposable key, leaves the agent running, and keeps audit entries.
set -euo pipefail

paprika=$1
export SSH_AUTH_SOCK="$HOME/.paprika/agent.sock"
[[ -x "$paprika" && -S "$SSH_AUTH_SOCK" ]] || {
    echo "Start the signed build's agent and pass its executable as the first argument." >&2
    exit 1
}

key="session-test-$(uuidgen)"
dir=$(mktemp -d)
created=no
cleanup() {
    rm -rf "$dir"
    if [[ $created == yes ]]; then "$paprika" delete "$key"; fi
}
trap cleanup EXIT

"$paprika" generate "$key" --curve p256
created=yes
"$paprika" show "$key" > "$dir/test.pub"
echo "Approve the policy change, then choose the two-signature session on the first request."
"$paprika" session "$key" --git 2m --ssh 2m --limit 2
# A separate CLI process must read the same settings from the keychain.
settings=$("$paprika" session "$key")
[[ $(grep -c 'up to 2 signatures within 2 min' <<< "$settings") == 2 ]]

for i in 1 2; do
    printf 'session test %s\n' "$i" > "$dir/$i"
    ssh-keygen -Y sign -n git -f "$dir/test.pub" "$dir/$i"
    ssh-keygen -Y check-novalidate -n git -s "$dir/$i.sig" < "$dir/$i"
done
audit=$("$paprika" status --audit --tail 20 | grep -F "  $key  ")
id=$(sed -n 's/.*\[touch \([^]]*\)\].*/\1/p' <<< "$audit")
[[ -n "$id" ]]
grep -Fq "[session $id]" <<< "$audit"
grep -Fq 'session signature 2 of 2' <<< "$audit"

# Independent CLI processes must not undo each other's revocation.
"$paprika" session "$key" --git off &
git_pid=$!
"$paprika" session "$key" --ssh off
wait "$git_pid"
settings=$("$paprika" session "$key")
[[ $(grep -c '  off$' <<< "$settings") == 2 ]]
echo "Session reuse, audit linkage and revocation passed."
