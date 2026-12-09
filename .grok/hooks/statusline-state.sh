#!/bin/bash
# Records the model Auto routed to and the compaction state of one session in
# ~/.grok/statusline-state/<session>.json, for ~/.grok/statusline.sh to read.
#
# Source: the agent-host daemon log for the session. Routing is per turn: the
# "Selected Agent Host turn runtime" line carries modelId "default", and the
# lines after it carry the resolved modelName. A tool call's line carries its
# toolCallId, which is the hook's toolUseId. Compaction: "Setting token
# details" lines carry usedTokens/maxTokens, "[summarization-trigger]" carries
# triggerThreshold, and the summarization lines carry its progress.
#
# Prints nothing and always exits 0, so it never changes a hook decision.

STATE_DIR="$HOME/.grok/statusline-state"
AH="$HOME/.grok/agent-host"
TAIL_BYTES=4000000

input=$(cat)
read -r sid event tool trigger < <(jq -r '[
  (.sessionId // .session_id // "-"),
  (.hook_event_name // .hookEventName // "-"),
  (.toolUseId // .tool_use_id // "-"),
  (.trigger // .compactTrigger // "-")
] | @tsv' <<<"$input" 2>/dev/null)
[[ -n $sid && $sid != - ]] || exit 0
[[ ${#tool} -lt 8 ]] && tool=""

mkdir -p "$STATE_DIR" 2>/dev/null || exit 0
state="$STATE_DIR/$sid.json"
[[ -s $state ]] || echo '{}' >"$state"

if [[ $event == SessionStart ]]; then
  find "$STATE_DIR" -name '*.json' -mtime +7 -delete 2>/dev/null
fi

pid=$(head -n1 "$AH/session-leases/$sid.lock" 2>/dev/null)
log=""
[[ $pid =~ ^[0-9]+$ ]] && log=$(ls -t "$AH"/daemon-logs/daemon-"$pid"-*.log 2>/dev/null | head -n1)

parsed=""
if [[ -n $log ]]; then
  parsed=$(tail -c "$TAIL_BYTES" "$log" | awk -v sid="$sid" -v tool="$tool" '
    function str(k,  s) {
      if (match($0, "\"?" k "\"?: ?\"[^\"]*\"")) {
        s = substr($0, RSTART, RLENGTH); sub(/^[^:]*: ?"/, "", s); sub(/"$/, "", s); return s
      }
      return ""
    }
    function num(k,  s) {
      if (match($0, "\"?" k "\"?: ?[0-9]+")) {
        s = substr($0, RSTART, RLENGTH); sub(/^[^:]*: ?/, "", s); return s
      }
      return ""
    }
    {
      c = str("conversationId"); if (c == "") c = str("sessionId")
      if (c != "") mine = (c == sid)
      if (index($0, "Selected Agent Host turn runtime")) {
        if (mine) { turn = str("generationUUID"); model = "" }
        next
      }
      m = str("modelName")
      if (tool != "" && m != "" && index($0, tool)) toolmodel = m
      if (!mine) next
      if (m != "") model = m
      if (index($0, "Setting token details")) { used = num("usedTokens"); max = num("maxTokens") }
      if (index($0, "[summarization-trigger]")) {
        t = num("triggerThreshold"); if (t != "") thr = t
        if (index($0, "Running the requested compaction")) { summ = "requested"; reason = str("triggerReason") }
      }
      if (index($0, "Starting new background summarization")) {
        summ = (str("summarizationMode") == "WaitForCompletion") ? "requested" : "running"
        reason = str("triggerReason")
      }
      if (index($0, "Keeping the attempt open")) summ = "held"
      if (index($0, "Blocking on background summarization")) summ = "blocking"
      if (index($0, "Background summarization completed")) summ = "ready"
      if (index($0, "Summarization with valid prefix is already underway")) { if (summ == "") summ = "running" }
      if (index($0, "Stashed pending summary")) summ = "stashed"
      if (index($0, "Persisted completed summarization")) summ = "persisted"
      if (index($0, "Summary includes transcript pointer") && index($0, sid)) persisted++
    }
    END {
      src = "turn"; if (toolmodel != "") { model = toolmodel; src = "tool" }
      if (thr == "" && max != "") { pad = int(max / 10); if (pad < 10000) pad = 10000; thr = max - pad }
      printf "%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%d\n", model, src, turn, used, max, thr, summ, reason, persisted
    }')
fi

IFS=$'\037' read -r model src turn used max thr summ reason persisted <<<"$parsed"

tmp="$state.$$"
jq --arg event "$event" --arg trigger "$trigger" \
   --arg model "$model" --arg src "$src" --arg turn "$turn" \
   --arg used "$used" --arg max "$max" --arg thr "$thr" \
   --arg summ "$summ" --arg reason "$reason" --argjson persisted "${persisted:-0}" \
   --argjson now "$(($(date +%s) * 1000))" '
  def n: if . == "" then null else tonumber end;
  . + {event: $event, updated_at_ms: $now}
  + (if $model != "" then {model: $model, model_source: $src, turn_id: $turn} else {} end)
  + (if $used != "" then {used_tokens: ($used|n), max_tokens: ($max|n)} else {} end)
  + (if $thr != "" then {compact_at_tokens: ($thr|n)} else {} end)
  + (if $summ != "" then {summarization: $summ, summarization_reason: $reason} else {} end)
  + {daemon_summaries: ([.daemon_summaries // 0, $persisted] | max)}
  + (if $event == "UserPromptSubmit" then {turn_started_at_ms: $now} else {} end)
  + (if $event == "PostCompact" then {compactions: ((.compactions // 0) + 1), last_compact_at_ms: $now} else {} end)
  # Compaction lifecycle: start, during, finish. Active while PreCompact has fired and
  # PostCompact/Stop has not, or while the daemon log says a summary is being made.
  | (if $event == "PreCompact" then true
     elif $event == "PostCompact" or $event == "Stop" then false
     else (.compacting // false) end) as $flag
  | (if $summ != "" then ($summ | IN("requested", "running", "blocking", "held"))
     else (.log_compacting // false) end) as $logact
  | ($flag or $logact) as $active
  | (.compaction_active // false) as $was
  | (if ($trigger == "-" or $trigger == "") then "" else $trigger end) as $trig
  | . + {compacting: $flag, log_compacting: $logact, compaction_active: $active}
  + (if $active and ($was | not) then
       {compaction_started_ms: $now, compaction_reason: (if $reason != "" then $reason elif $trig != "" then $trig else "auto" end)}
     elif $active and $reason != "" then {compaction_reason: $reason}
     else {} end)
  + (if ($active | not) and $was then
       {compaction_finished_ms: $now, compaction_finished_reason: (.compaction_reason // "auto")}
     else {} end)
' "$state" >"$tmp" 2>/dev/null && mv "$tmp" "$state" || rm -f "$tmp"

exit 0
