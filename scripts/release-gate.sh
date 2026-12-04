#!/usr/bin/env bash
# The release lock: a release goes ahead only when every check on the commit
# it's for has passed (CI, Installer with the update + normal-use run, App,
# Security, and any other check that ran there). Checks still running are
# waited for (up to 45 minutes), so a tag can be pushed right after the merge.
#
#   scripts/release-gate.sh <commit>     (needs GH_TOKEN and GITHUB_REPOSITORY)
set -euo pipefail
sha=${1:?commit}
repo=${GITHUB_REPOSITORY:?}
required=(CI Installer App Security)
deadline=$((SECONDS + 45 * 60))

while :; do
  # Newest first: the latest run of each workflow on this commit (a re-run
  # of failed jobs updates the same run).
  runs=$(gh api "repos/$repo/actions/runs?head_sha=$sha&event=push&per_page=100" \
    --jq '.workflow_runs[] | select(.name != "Release") | [.name, .status, (.conclusion // ""), .html_url] | @tsv')
  waiting=() failed=()
  for w in "${required[@]}"; do
    line=$(printf '%s\n' "$runs" | awk -F'\t' -v w="$w" '$1 == w' | head -n1)
    if [ -z "$line" ]; then waiting+=("$w (not started)"); fi
  done
  seen=""
  while IFS=$'\t' read -r name status conclusion url; do
    [ -n "$name" ] || continue
    case " $seen " in *" $name "*) continue ;; esac
    seen="$seen $name"
    if [ "$status" != completed ]; then
      waiting+=("$name")
    elif [ "$conclusion" != success ] && [ "$conclusion" != skipped ]; then
      failed+=("$name: $conclusion ($url)")
    fi
  done <<< "$runs"

  if [ ${#failed[@]} -gt 0 ]; then
    echo "::error::Not releasing: checks on $sha failed:"
    printf '  %s\n' "${failed[@]}"
    exit 1
  fi
  if [ ${#waiting[@]} -eq 0 ]; then
    echo "Every check on $sha passed:"
    printf '%s\n' "$runs" | awk -F'\t' '!s[$1]++ { print "  " $1 ": " $3 }'
    exit 0
  fi
  if [ $SECONDS -ge $deadline ]; then
    echo "::error::Not releasing: still waiting on ${waiting[*]} after 45 minutes."
    exit 1
  fi
  echo "waiting on: ${waiting[*]}"
  sleep 30
done
