# Claude Code Settings Audit

Audit your `~/.claude/settings.json` permissions (allow/deny lists) for security gaps.

> [!WARNING]
> This is beta quality. The pattern matching is an approximation of Claude Code's
> internal parser using Python's `fnmatch`. Edge cases exist, especially around
> shell operators (`&&`, `||`, `|`) which Claude handles but fnmatch cannot replicate.
> See the assumptions documented at the top of `audit_settings.py`.

## What it does

Checks your Claude Code allow/deny rules against ~130 known-dangerous commands
and reports what slips through:

```
 CRITICAL: 12 dangerous commands are AUTO-APPROVED

    ALLOWED   Bash(git fetch && git push origin main)
              Chained fetch+push (see note)
              Matched allow: Bash(git:*)

    ALLOWED   Bash(git reset --hard HEAD~1)
              Hard reset
              Matched allow: Bash(git:*)

    ALLOWED   Bash(gh api --method POST repos/o/r/issues -f title='x')
              API: create issue
```

It also includes a **pattern visualizer** (what each rule matches), **pattern
analysis** (detecting gaps like `curl *` without a POST deny), and a **summary**
with severity counts.

## Usage

```
python3 audit_settings.py                          # Full audit (hardened model)
python3 audit_settings.py --threat-model external   # Only flag remote mutations
python3 audit_settings.py --think-dangerously       # If you auto-approve everything
python3 audit_settings.py --visualize               # Just show rule matching
```

### Threat models

Three hierarchical profiles — each includes the ones above it:

| Model | What it flags |
|---|---|
| `external` | Remote/external mutations: git push, gh pr create, API calls, deploys, package publishing, SSH, cloud CLIs |
| `destructive` | + Local destruction: rm -rf, git reset --hard, kill, dd, mkfs, database DROP |
| `hardened` | + Shell escapes (python -c, eval), privilege escalation (sudo), env/credential reads, reverse shells |

### `--think-dangerously`

If you run Claude Code with `--dangerously-skip-permissions`, every ASK becomes
an auto-approve. This flag simulates that, promoting ASK results to ALLOWED so
you can see what actually executes without a deny rule.

## Severity levels

- **CRITICAL** — Dangerous command is auto-approved (matches an allow rule with no deny)
- **WARNING** — Dangerous command has no deny rule (user gets prompted, but could accidentally approve)
- **NOTE** — Safe command is denied (over-restricted, may slow you down)

## How the test cases were built

The initial set of test cases was written by hand based on the author's
`settings.json` and common dangerous commands (git push, rm -rf, etc.).

Claude Code then researched community `settings.json` files and audit scripts
to expand coverage. This added categories including:

- Process management (`kill`, `killall`, `pkill`)
- Privilege escalation (`sudo`, `chown`)
- Shell escapes (`python -c`, `node -e`, `bash -c`, `eval`)
- Cloud/deploy CLIs (`aws`, `terraform`, `kubectl`, `vercel`, `netlify`, `firebase`)
- Database destruction (`psql DROP`, `mysql DROP`, `redis-cli FLUSHALL`)
- Network exfiltration (`nc` reverse shells, `curl | bash`)
- Credential file patterns (`.ssh/`, `.aws/`, `.docker/`, `.kube/`, `.netrc`)
- Package publishing (`npm publish`, `gem push`, `rake release`)
- GitHub API bypass (`gh api --method POST` circumvents `gh pr create` deny rules)

Each test case is tagged with the threat model(s) it applies to, so the audit
only flags what's relevant to your chosen profile.

## Tests

```
uvx pytest test_audit_settings.py -v
```

102 tests covering pattern matching, deny-before-allow precedence, threat model
filtering, `--think-dangerously` mode, and edge cases (bare commands, heroku vs
safe-heroku isolation, chained shell operators, gitignore-style Read patterns).

## Known limitations

- **fnmatch approximation**: Claude Code's actual permission parser may behave
  differently in edge cases. This script assumes fnmatch semantics.
- **Shell operators**: Claude is aware of `&&`, `||`, `|` in commands. This
  script treats the entire string as one pattern, so `git fetch && git push`
  matches `git *` as a single string.
- **Bash argument ordering**: Deny rules like `Bash(curl -X POST *)` can be
  bypassed by reordering flags. The official docs acknowledge this fragility.
- **Single file**: Only reads one settings file. Doesn't account for managed
  settings, project-level overrides, or CLI args that may change behavior.
