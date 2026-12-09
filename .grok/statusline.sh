#!/bin/bash
# Grok status row: branch, the model Auto routed to, context left, compaction.
# ~/.grok/hooks/statusline-state.sh writes ~/.grok/statusline-state/<session>.json
# on hook events; this script also asks it to re-read the daemon log on each
# refresh, so a compaction that runs between hook events still shows up.
input=$(cat)
jq -e . >/dev/null 2>&1 <<<"$input" || input='{}'
sid=$(jq -r '.session_id // empty' <<<"$input")
state="$HOME/.grok/statusline-state/$sid.json"

if [[ -n $sid ]]; then
  mtime=$(stat -f %m "$state" 2>/dev/null || echo 0)
  if (( $(date +%s) - mtime >= 1 )); then
    printf '{"sessionId":"%s","hook_event_name":"StatusRefresh"}\n' "$sid" \
      | "$HOME/.grok/hooks/statusline-state.sh" >/dev/null 2>&1
  fi
fi
[[ -n $sid && -s $state ]] || state=/dev/null

jq -rn --argjson p "$input" --slurpfile s "$state" --argjson now "$(($(date +%s) * 1000))" '
  ($s[0] // {}) as $s
  | def k: if . >= 1000 then "\((. / 1000) | round)k" else tostring end;
  def secs(ms): "\(((ms / 1000) | floor))s";
  ($p.model.display_name // $p.model.id) as $shown
  | (($s.compaction_active // false) and ($now - ($s.compaction_started_ms // $now) < 900000)) as $active
  | (($s.compaction_finished_ms // 0) as $f
     | ($f > 0 and ($s.compaction_active // false | not) and ($now - $f) < 60000)) as $just
  | [ ($p.workspace.branch // empty),
      (if $s.model then
         (if $shown and $shown != $s.model then "\($s.model) (\($shown))" else $s.model end)
       else ($shown // empty) end),
      (if $p.context_window.remaining_percentage != null
         then "\($p.context_window.remaining_percentage)% ctx left" else empty end),
      (if $active then
         "compacting now: \($s.compaction_reason // "auto") · \(secs($now - $s.compaction_started_ms))"
       elif $just then
         "compacted: \($s.compaction_finished_reason // "auto") · took \(secs($s.compaction_finished_ms - ($s.compaction_started_ms // $s.compaction_finished_ms)))"
       elif $s.compact_at_tokens and $s.used_tokens then
         "compacts at \($s.compact_at_tokens | k) (\(([$s.compact_at_tokens - $s.used_tokens, 0] | max) | k) free)"
       else empty end),
      ([$s.compactions // 0, $s.daemon_summaries // 0] | max) as $c
      | (if $c > 0 then "\($c)× compacted" else empty end)
    ] | join(" │ ")
'
