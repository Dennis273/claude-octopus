# Security Audit Report - Claude Octopus

**Date:** 2026-02-13
**Scope:** Full codebase security review
**Version Audited:** 8.7.0

---

## Executive Summary

Claude Octopus is a multi-agent orchestration plugin (~34,700 lines of shell code) that coordinates Codex CLI, Gemini CLI, and Claude for parallel AI workflows. The codebase demonstrates strong security awareness with input validation, command allowlisting, and content framing for untrusted output. However, the audit identified **27 findings** across critical, high, medium, and low severity categories.

| Severity | Count |
|----------|-------|
| Critical | 1     |
| High     | 4     |
| Medium   | 10    |
| Low      | 12    |

**No hardcoded secrets or credentials were found committed to the repository.**

---

## Critical Findings

### C-1: Command Injection via `eval` in `install_tool()`

**File:** `scripts/orchestrate.sh:9867`

```bash
install_tool() {
    local tool="$1"
    local install_cmd
    install_cmd=$(get_install_command "$tool")
    if eval "$install_cmd" 2>&1 | sed 's/^/      /'; then
```

**Risk:** `eval` executes the install command string. While `get_install_command()` currently uses a hardcoded `case` statement, the pattern is fragile. Some returned commands include `sudo`, making `eval` + `sudo` a dangerous combination. Any future change that allows user influence over `install_cmd` creates a direct shell injection vector.

**Fix:** Replace `eval "$install_cmd"` with array-based execution. Store commands as arrays and execute directly.

---

## High Severity Findings

### H-1: jq Filter Injection via Unvalidated Model Names

**File:** `scripts/orchestrate.sh:1260-1291`

```bash
jq ".overrides.${provider} = \"${model}\"" "$config_file" > "${config_file}.tmp"
```

**Risk:** `$model` is interpolated directly into jq filter expressions. A model name containing `"` followed by jq syntax could break out of the string context and inject arbitrary jq expressions, potentially modifying unintended fields in the config file.

**Fix:** Use `jq --arg`:
```bash
jq --arg model "$model" '.overrides.'"$provider"' = $model' "$config_file"
```

### H-2: yq Expression Injection via Phase/Provider Names

**File:** `scripts/orchestrate.sh:10965-11034`

```bash
yq eval ".phases[] | select(.name == \"$phase_name\") | .$field" "$yaml_file"
```

**Risk:** `$phase_name`, `$field`, and `$provider` are directly interpolated into `yq eval` expressions. A crafted `embrace.yaml` from a malicious repository could inject yq expressions through phase names containing escaped quotes.

**Fix:** Validate phase/provider names to alphanumeric-only, or use `yq`'s `--arg` parameter passing.

### H-3: JSON Injection in `queue_for_review()` via Unsanitized Prompt

**File:** `scripts/orchestrate.sh:5477-5481`

```bash
entry=$(cat << EOF
{"id":"$review_id","phase":"$phase","status":"$status","output_file":"$output_file","prompt":"$(echo "$prompt" | tr '\n' ' ' | cut -c1-100)","created_at":"...","reviewed":false}
EOF
)
```

**Risk:** `$prompt`, `$phase`, `$status`, `$output_file` are interpolated into JSON without escaping. A prompt containing `"` characters will corrupt the review queue or inject arbitrary JSON fields. The `json_escape()` function exists but is not used here.

**Fix:** Use `jq -n --arg` for safe JSON construction.

### H-4: TOCTOU Race Condition in File Locking

**File:** `scripts/orchestrate.sh:307-341`

```bash
# Check → gap → acquire = race condition
if [[ -f "$lockfile" ]]; then
    return 1
fi
touch "$lockfile"        # NOT atomic
trap "rm -f $lockfile" EXIT  # Overrides global cleanup trap
```

**Risk:** Classic TOCTOU between checking the lock file and creating it. Two concurrent processes can both pass the check and both acquire the "lock". Additionally, the `trap` on line 329 overrides the global EXIT trap for `$OCTOPUS_TMP_DIR` cleanup, causing temp file leaks.

**Fix:** Use `mkdir "$lockfile"` (atomic on POSIX) or `flock`. Use subshell traps instead of overriding the global trap.

---

## Medium Severity Findings

### M-1: `build_provider_env()` Defined but Never Called

**File:** `scripts/orchestrate.sh:791-810`

**Risk:** This function is designed to isolate environment variables for external CLI providers using `env -i`, but is never called in the actual execution paths (`spawn_agent`, `run_agent_sync`). External CLI processes inherit the full environment, including SSH keys, cloud credentials, and other sensitive data. The security feature documented in v8.7.0 is not actually implemented.

**Fix:** Integrate `build_provider_env()` into `spawn_agent()` and `run_agent_sync()`.

### M-2: URL Validation Bypass via DNS Rebinding and IPv6

**File:** `scripts/orchestrate.sh:94-145`

**Risk:** Multiple bypass vectors:
- **DNS rebinding:** Hostnames resolving to private IPs bypass all checks (validation is hostname-based, not IP-based)
- **IPv4-mapped IPv6:** `::ffff:127.0.0.1` or `::ffff:10.0.0.1` bypass filters
- **Decimal/octal IP encoding:** `0x7f.0.0.1`, `2130706433` are not checked
- **Incomplete 0.0.0.0/8 range:** Only exact `0.0.0.0` is blocked

**Fix:** Resolve hostnames to IPs before validation. Add IPv4-mapped IPv6 checks.

### M-3: Session ID Path Traversal

**File:** `scripts/orchestrate.sh:567-574`

```bash
CLAUDE_CODE_SESSION="${CLAUDE_SESSION_ID:-}"
SESSION_RESULTS_DIR="${WORKSPACE_DIR}/results/${CLAUDE_CODE_SESSION}"
```

**Risk:** `CLAUDE_SESSION_ID` is used in directory path construction without validation. A malicious value like `../../etc` could write files outside the workspace directory.

**Fix:** Validate session ID to contain only `[a-zA-Z0-9_-]`.

### M-4: `sed` Injection via `$session_id`

**File:** `scripts/orchestrate.sh:1335-1338`

```bash
sed -i.bak "s/\"session_id\": \"\"/\"session_id\": \"$session_id\"/" "$USAGE_FILE"
```

**Risk:** If `$session_id` contains sed metacharacters (`/`, `&`, `\`), it could inject arbitrary sed commands.

**Fix:** Sanitize session ID or use `jq` for JSON updates.

### M-5: Codex Sandbox Mode Not Validated

**File:** `scripts/orchestrate.sh:715-727`

```bash
local codex_sandbox="${OCTOPUS_CODEX_SANDBOX:-workspace-write}"
local sandbox_flag="--sandbox ${codex_sandbox}"
echo "codex exec --model ${model} ${sandbox_flag}"
```

**Risk:** `OCTOPUS_CODEX_SANDBOX` is not validated against allowed values. Malicious values like `danger-full-access --extra-flag` could inject additional flags via the string-based command construction.

**Fix:** Validate against an allowlist: `workspace-write`, `read-only`, `danger-full-access`.

### M-6: Unquoted Variable Expansions in `for` Loops

**File:** `scripts/orchestrate.sh:975, 6211, 8006, 8359, 11223`

```bash
for f in $result_pattern; do    # Contains * globs - subject to expansion
for entry in $detected; do
for pid in $pids; do
```

**Risk:** Unquoted expansions are subject to word splitting and filename globbing. `$result_pattern` is particularly dangerous as it intentionally contains `*`.

**Fix:** Use `set -f` consistently before glob-containing loops, or use proper bash arrays.

### M-7: GitHub Actions `github.base_ref` Shell Injection

**File:** `.github/workflows/claude-octopus.yml:145`

```yaml
FILES=$(git diff --name-only origin/${{ github.base_ref }}...HEAD | tr '\n' ' ')
```

**Risk:** `github.base_ref` is interpolated directly into a `run:` shell command. An attacker controlling the base branch name of a forked-repo PR could inject shell metacharacters.

**Fix:** Pass through an environment variable:
```yaml
env:
  BASE_REF: ${{ github.base_ref }}
run: |
  FILES=$(git diff --name-only "origin/${BASE_REF}...HEAD" | tr '\n' ' ')
```

### M-8: Audit Log JSON Injection (Multiple Locations)

**File:** `scripts/orchestrate.sh:5407-5409`

```bash
entry=$(cat << EOF
{"timestamp":"...","action":"$action","reason":"$reason","reviewer":"$reviewer"...}
EOF
)
```

**Risk:** Multiple heredoc-based JSON construction sites lack JSON escaping. Same pattern found in `metrics-tracker.sh` and `state-manager.sh`.

**Fix:** Use `jq -n --arg` for all JSON construction.

### M-9: Trap Override Causes Temp Directory Leak

**File:** `scripts/orchestrate.sh:329, 338`

```bash
trap "rm -f $lockfile" EXIT    # Replaces global cleanup trap
trap - EXIT                     # Clears all EXIT traps
```

**Risk:** Calling `atomic_json_update()` permanently destroys the global EXIT trap for `$OCTOPUS_TMP_DIR` cleanup. Temp files containing prompts and results persist on disk after exit.

**Fix:** Do not use global EXIT traps for lock cleanup. Use direct `rm -f` in a finally block.

### M-10: Incomplete JSON Escaping in `json_escape()`

**File:** `scripts/orchestrate.sh:4745-4758`

**Risk:** Missing escaping for JSON control characters U+0000 through U+001F (only some are handled). Used in OpenRouter API payload construction, where malformed JSON could cause unexpected behavior.

**Fix:** Use `jq -Rs .` for reliable JSON string escaping.

---

## Low Severity Findings

### L-1: API Key Partial Exposure in Logs

**File:** `scripts/orchestrate.sh:3482, 4991, 5029`

Shows 7-8 chars from start + 4 from end of API keys. Reveals up to 12 characters. **Fix:** Show only last 4 characters.

### L-2: Debug Help Suggests Printing API Keys

**File:** `scripts/orchestrate.sh:4282-4283`

Suggests `echo $OPENAI_API_KEY | cut -c1-10`. **Fix:** Suggest `echo ${#OPENAI_API_KEY}` instead.

### L-3: Prompt Content Written to Unprotected Result Files

**File:** `scripts/orchestrate.sh:8715`

Full user prompts persist in `~/.claude-octopus/results/` without access restrictions. **Fix:** Set 0600 permissions on result files.

### L-4: `get_agent_command()` Returns String-Based Commands

**File:** `scripts/orchestrate.sh:708-748`

`read -ra cmd_array <<< "$cmd"` splitting is fragile for quoted arguments. Array-based `get_agent_command_array()` exists but is unused. **Fix:** Use the array-based version.

### L-5: Agent Command Allowlist Too Broad

**File:** `scripts/orchestrate.sh:4728-4741`

Prefix `env*` in the allowlist matches any command starting with "env". **Fix:** Use precise patterns like `env NODE_NO_WARNINGS*`.

### L-6: `set -u` (nounset) Not Enabled

**File:** `scripts/orchestrate.sh:7`

Undefined variables silently expand to empty strings. **Fix:** Enable `set -euo pipefail`.

### L-7: Gemini Flag Initialized to Permissive `-y`

**File:** `scripts/orchestrate.sh:732`

Default initialization is auto-accept before the case statement overrides it. **Fix:** Initialize as `""` for fail-safe behavior.

### L-8: `.gitignore` Missing Sensitive File Patterns

Missing `.env.*`, `*.key`, `*.pem`, `*.p12`, `credentials.json`. **Fix:** Add these patterns.

### L-9: SECURITY.md Version Coverage Stale

References v4.6.x as latest; actual version is 8.7.0. Security features from v5.x-v8.7.0 are undocumented.

### L-10: Session Sync JSON Not Escaped

**File:** `hooks/session-sync.sh:22`

Session ID interpolated directly into JSON string. **Fix:** Validate alphanumeric or use `jq`.

### L-11: Placeholder API Keys in Skill Documentation

**File:** `.claude/skills/skill-parallel-agents.md:701`

`sk-or-...` pattern may confuse secret scanners. **Fix:** Use clearly fake values.

### L-12: JSON Injection in Metrics/State Scripts

**Files:** `scripts/metrics-tracker.sh`, `scripts/state-manager.sh`

Same heredoc-based JSON injection pattern as the main orchestrator. **Fix:** Use `jq` for all JSON construction.

---

## Positive Security Practices

The codebase implements several commendable security controls:

1. **`validate_workspace_path()`** - Rejects `..`, shell metacharacters, restricts to `$HOME`/`/tmp`
2. **`validate_external_url()`** - HTTPS-only, blocks private IPs and metadata endpoints
3. **`wrap_untrusted_content()`** - Frames external AI output with trust boundaries
4. **`secure_tempfile()`** - Uses `mktemp` in a randomized temp directory
5. **`set -eo pipefail`** - Catches errors early
6. **Array-based command construction** - `get_agent_command_array()` prevents word splitting
7. **API key masking** - `mask_api_key()` redacts keys in verbose output
8. **Content truncation** - External content limited to prevent prompt stuffing
9. **Result integrity** - SHA-256 hashing for verification
10. **Deploy-time secret scanning** - `deploy.sh` checks for committed secrets

---

## Recommended Priority Actions

1. **[Critical]** Replace `eval` in `install_tool()` with direct array execution
2. **[High]** Fix TOCTOU race in `atomic_json_update()` using `mkdir` or `flock`
3. **[High]** Use `jq --arg` for all jq/yq expression interpolation
4. **[High]** Apply `json_escape()` or `jq -n` in all JSON construction sites
5. **[Medium]** Activate `build_provider_env()` in actual execution paths
6. **[Medium]** Validate `CLAUDE_SESSION_ID` to alphanumeric-only
7. **[Medium]** Fix CI workflow to pass `github.base_ref` via env variable
8. **[Medium]** Resolve hostnames to IPs in URL validation
