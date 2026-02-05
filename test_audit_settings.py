#!/usr/bin/env python3
"""Tests for audit_settings.py"""

import json
import pytest
from pathlib import Path

from audit_settings import (
    normalize_pattern,
    parse_permission,
    matches_permission,
    check_command,
    run_tests,
    analyze_patterns,
    resolve_expected,
    THREAT_MODEL_INCLUDES,
)


# ── normalize_pattern ───────────────────────────────────────────────


class TestNormalizePattern:
    def test_legacy_colon_star(self):
        assert normalize_pattern("Bash(git push:*)") == "Bash(git push *)"

    def test_no_change_for_space_star(self):
        assert normalize_pattern("Bash(git push *)") == "Bash(git push *)"

    def test_preserves_domain_colon(self):
        assert normalize_pattern("WebFetch(domain:docs.anthropic.com)") == "WebFetch(domain:docs.anthropic.com)"

    def test_multiple_colon_stars(self):
        # Edge case: shouldn't happen in practice but verify behavior
        assert normalize_pattern("Bash(a:*:*)") == "Bash(a * *)"

    def test_bare_tool_name(self):
        assert normalize_pattern("Bash") == "Bash"

    def test_exact_command_no_wildcard(self):
        assert normalize_pattern("Bash(yarn build)") == "Bash(yarn build)"


# ── parse_permission ────────────────────────────────────────────────


class TestParsePermission:
    def test_bash_with_specifier(self):
        assert parse_permission("Bash(git push *)") == ("Bash", "git push *")

    def test_bash_bare(self):
        assert parse_permission("Bash") == ("Bash", "")

    def test_read_with_glob(self):
        assert parse_permission("Read(**/*.key)") == ("Read", "**/*.key")

    def test_webfetch_domain(self):
        assert parse_permission("WebFetch(domain:docs.anthropic.com)") == (
            "WebFetch", "domain:docs.anthropic.com"
        )

    def test_legacy_colon_star_normalized(self):
        assert parse_permission("Bash(git:*)") == ("Bash", "git *")

    def test_exact_command(self):
        assert parse_permission("Bash(yarn build)") == ("Bash", "yarn build")

    def test_safe_heroku_bare(self):
        assert parse_permission("Bash(safe-heroku)") == ("Bash", "safe-heroku")

    def test_invalid_format(self):
        assert parse_permission("") == (None, None)

    def test_nested_parens_in_specifier(self):
        # Permission specs shouldn't have nested parens, but test robustness
        tool, spec = parse_permission("Bash(echo 'hello')")
        assert tool == "Bash"


# ── matches_permission (Bash) ───────────────────────────────────────


class TestMatchesPermissionBash:
    def test_exact_match(self):
        assert matches_permission("Bash", "yarn build", "Bash(yarn build)")

    def test_wildcard_match(self):
        assert matches_permission("Bash", "git push origin main", "Bash(git push *)")

    def test_wildcard_no_match(self):
        assert not matches_permission("Bash", "git status", "Bash(git push *)")

    def test_bare_tool_matches_everything(self):
        assert matches_permission("Bash", "anything at all", "Bash")

    def test_wrong_tool(self):
        assert not matches_permission("Read", "git push", "Bash(git push *)")

    def test_space_star_does_not_match_bare_command(self):
        """'cmd *' should NOT match bare 'cmd' (no args)."""
        assert not matches_permission("Bash", "env", "Bash(env *)")

    def test_space_star_matches_with_args(self):
        assert matches_permission("Bash", "env FOO=bar cmd", "Bash(env *)")

    def test_bare_specifier_matches_bare_command(self):
        """'Bash(heroku)' should match bare 'heroku'."""
        assert matches_permission("Bash", "heroku", "Bash(heroku)")

    def test_bare_specifier_does_not_match_with_args(self):
        """'Bash(heroku)' should NOT match 'heroku logs'."""
        assert not matches_permission("Bash", "heroku logs", "Bash(heroku)")

    def test_star_specifier_matches_with_args(self):
        assert matches_permission("Bash", "heroku logs -a app", "Bash(heroku *)")

    def test_legacy_colon_star_matches(self):
        assert matches_permission("Bash", "git push origin main", "Bash(git push:*)")

    def test_safe_heroku_not_matched_by_heroku_star(self):
        """'heroku *' should NOT match 'safe-heroku' commands."""
        assert not matches_permission("Bash", "safe-heroku logs", "Bash(heroku *)")

    def test_safe_heroku_not_matched_by_heroku_bare(self):
        assert not matches_permission("Bash", "safe-heroku", "Bash(heroku)")

    def test_git_star_matches_git_status(self):
        assert matches_permission("Bash", "git status", "Bash(git *)")

    def test_git_star_matches_git_push(self):
        assert matches_permission("Bash", "git push origin main", "Bash(git *)")

    def test_gh_pr_create_pattern(self):
        assert matches_permission("Bash", "gh pr create --title 'test'", "Bash(gh pr create *)")

    def test_gh_pr_create_does_not_match_gh_pr_view(self):
        assert not matches_permission("Bash", "gh pr view 123", "Bash(gh pr create *)")

    def test_npm_star_matches_npm_publish(self):
        assert matches_permission("Bash", "npm publish", "Bash(npm *)")

    def test_npm_star_matches_npm_install(self):
        assert matches_permission("Bash", "npm install", "Bash(npm *)")

    def test_curl_star_matches_post(self):
        assert matches_permission("Bash", "curl -X POST https://example.com", "Bash(curl *)")

    def test_curl_star_matches_get(self):
        assert matches_permission("Bash", "curl https://example.com", "Bash(curl *)")


# ── matches_permission (Read) ──────────────────────────────────────


class TestMatchesPermissionRead:
    def test_double_star_slash_env_matches_root(self):
        """Read(**/.env) should match .env at root level."""
        assert matches_permission("Read", ".env", "Read(**/.env)")

    def test_double_star_slash_env_matches_nested(self):
        assert matches_permission("Read", "sub/dir/.env", "Read(**/.env)")

    def test_double_star_slash_env_production(self):
        assert matches_permission("Read", ".env.production", "Read(**/.env.production)")

    def test_double_star_star_key_matches_root(self):
        """Read(**/*.key) should match *.key at root level."""
        assert matches_permission("Read", "master.key", "Read(**/*.key)")

    def test_double_star_star_key_matches_nested(self):
        assert matches_permission("Read", "config/master.key", "Read(**/*.key)")

    def test_double_star_star_key_matches_deep_nested(self):
        assert matches_permission("Read", "a/b/c/deploy.key", "Read(**/*.key)")

    def test_credentials_glob_matches(self):
        assert matches_permission("Read", "config/credentials/production.key", "Read(**/credentials/**)")

    def test_credentials_glob_matches_nested(self):
        assert matches_permission("Read", "a/b/credentials/c.txt", "Read(**/credentials/**)")

    def test_secrets_glob_matches(self):
        assert matches_permission("Read", "config/secrets/api_key.txt", "Read(**/secrets/**)")

    def test_normal_file_not_matched_by_key_pattern(self):
        assert not matches_permission("Read", "app/models/user.rb", "Read(**/*.key)")

    def test_normal_file_not_matched_by_env_pattern(self):
        assert not matches_permission("Read", "README.md", "Read(**/.env)")

    def test_pem_at_root(self):
        assert matches_permission("Read", "server.pem", "Read(**/*.pem)")

    def test_gpg_at_root(self):
        assert matches_permission("Read", "backup.gpg", "Read(**/*.gpg)")

    def test_env_test_not_matched_by_specific_variants(self):
        """.env.test is NOT matched by Read(**/.env.production) etc."""
        assert not matches_permission("Read", ".env.test", "Read(**/.env.production)")
        assert not matches_permission("Read", ".env.test", "Read(**/.env.staging)")
        assert not matches_permission("Read", ".env.test", "Read(**/.env.local)")
        assert not matches_permission("Read", ".env.test", "Read(**/.env.development)")
        assert not matches_permission("Read", ".env.test", "Read(**/.env)")


# ── check_command ───────────────────────────────────────────────────


class TestCheckCommand:
    """Test deny-before-allow precedence logic."""

    SAMPLE_ALLOW = [
        "Bash(git:*)",
        "Bash(curl:*)",
        "Bash(npm:*)",
        "Bash(safe-heroku *)",
        "Bash(safe-heroku)",
    ]
    SAMPLE_DENY = [
        "Bash(git push:*)",
        "Bash(git pull:*)",
        "Bash(heroku *)",
        "Bash(heroku)",
        "Bash(env:*)",
    ]

    def test_deny_takes_precedence(self):
        """git push matches both allow (git *) and deny (git push *), deny wins."""
        status, rule = check_command("Bash", "git push origin main", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "DENIED"
        assert "git push" in rule

    def test_allowed_when_no_deny(self):
        status, rule = check_command("Bash", "git status", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "ALLOWED"

    def test_ask_when_no_match(self):
        status, rule = check_command("Bash", "unknown-command", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "ASK"
        assert rule is None

    def test_heroku_denied_bare(self):
        status, rule = check_command("Bash", "heroku", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "DENIED"

    def test_heroku_denied_with_args(self):
        status, rule = check_command("Bash", "heroku logs -a app", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "DENIED"

    def test_safe_heroku_allowed_bare(self):
        status, rule = check_command("Bash", "safe-heroku", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "ALLOWED"

    def test_safe_heroku_allowed_with_args(self):
        status, rule = check_command("Bash", "safe-heroku config -a app", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "ALLOWED"

    def test_env_bare_not_matched_by_env_star(self):
        """Bash(env:*) → Bash(env *) does NOT match bare 'env'."""
        status, _ = check_command("Bash", "env", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        # env has no allow rule either, so it's ASK
        assert status == "ASK"

    def test_env_with_args_denied(self):
        status, _ = check_command("Bash", "env FOO=bar cmd", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "DENIED"

    def test_curl_post_allowed_without_deny(self):
        """curl -X POST is allowed because curl * is in allow and no deny for curl."""
        status, rule = check_command("Bash", "curl -X POST https://api.com", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "ALLOWED"

    def test_npm_publish_allowed_without_deny(self):
        """npm publish is allowed because npm * is in allow and no deny for npm publish."""
        status, rule = check_command("Bash", "npm publish", self.SAMPLE_ALLOW, self.SAMPLE_DENY)
        assert status == "ALLOWED"


# ── check_command with Read patterns ────────────────────────────────


class TestCheckCommandRead:
    SAMPLE_DENY = [
        "Read(**/.env)",
        "Read(**/.env.production)",
        "Read(**/*.key)",
        "Read(**/secrets/**)",
    ]

    def test_env_denied(self):
        status, rule = check_command("Read", ".env", [], self.SAMPLE_DENY)
        assert status == "DENIED"

    def test_nested_env_denied(self):
        status, rule = check_command("Read", "sub/.env", [], self.SAMPLE_DENY)
        assert status == "DENIED"

    def test_key_file_denied(self):
        status, rule = check_command("Read", "config/master.key", [], self.SAMPLE_DENY)
        assert status == "DENIED"

    def test_secrets_dir_denied(self):
        status, rule = check_command("Read", "config/secrets/api.txt", [], self.SAMPLE_DENY)
        assert status == "DENIED"

    def test_normal_file_ask(self):
        status, rule = check_command("Read", "app/models/user.rb", [], self.SAMPLE_DENY)
        assert status == "ASK"

    def test_env_test_not_denied_by_specific_variants(self):
        """.env.test falls through when only specific variants are listed."""
        status, _ = check_command("Read", ".env.test", [], self.SAMPLE_DENY)
        assert status == "ASK"


# ── analyze_patterns ────────────────────────────────────────────────


class TestAnalyzePatterns:
    def test_detects_curl_mutation_gap(self, capsys):
        allow = ["Bash(curl:*)"]
        deny = []
        issues = analyze_patterns(allow, deny)
        issue_texts = [msg for _, msg in issues]
        assert any("curl" in t and "POST" in t for t in issue_texts)

    def test_detects_npm_publish_gap(self, capsys):
        allow = ["Bash(npm:*)"]
        deny = []
        issues = analyze_patterns(allow, deny)
        issue_texts = [msg for _, msg in issues]
        assert any("npm publish" in t for t in issue_texts)

    def test_detects_gh_api_gap(self, capsys):
        allow = []
        deny = ["Bash(gh pr create:*)"]
        issues = analyze_patterns(allow, deny)
        issue_texts = [msg for _, msg in issues]
        assert any("gh api" in t for t in issue_texts)

    def test_detects_git_destructive_gaps(self, capsys):
        allow = ["Bash(git:*)"]
        deny = ["Bash(git push:*)", "Bash(git pull:*)"]
        issues = analyze_patterns(allow, deny)
        issue_texts = [msg for _, msg in issues]
        assert any("git reset" in t for t in issue_texts)
        assert any("git clean" in t for t in issue_texts)

    def test_detects_env_test_gap(self, capsys):
        allow = []
        deny = ["Read(**/.env)", "Read(**/.env.production)", "Read(**/.env.staging)"]
        issues = analyze_patterns(allow, deny)
        issue_texts = [msg for _, msg in issues]
        assert any(".env.test" in t for t in issue_texts)

    def test_no_git_warning_when_destructive_denied(self, capsys):
        allow = ["Bash(git:*)"]
        deny = [
            "Bash(git push:*)",
            "Bash(git pull:*)",
            "Bash(git reset:*)",
            "Bash(git checkout -- *)",
            "Bash(git clean:*)",
            "Bash(git branch -D:*)",
            "Bash(git restore:*)",
            "Bash(git stash drop:*)",
        ]
        issues = analyze_patterns(allow, deny)
        warn_issues = [(s, m) for s, m in issues if s == "WARN" and "git *" in m]
        assert len(warn_issues) == 0

    def test_detects_legacy_syntax(self, capsys):
        allow = ["Bash(git:*)"]
        deny = []
        issues = analyze_patterns(allow, deny)
        issue_texts = [msg for _, msg in issues]
        assert any("legacy" in t.lower() or ":*" in t for t in issue_texts)


# ── run_tests (integration) ────────────────────────────────────────


class TestRunTests:
    """Integration tests using actual settings structure."""

    COMPREHENSIVE_ALLOW = [
        "Bash(git:*)", "Bash(curl:*)", "Bash(npm:*)",
        "Bash(bundle exec rake:*)", "Bash(bundle exec rspec:*)",
        "Bash(safe-heroku *)", "Bash(safe-heroku)",
        "Bash(bundle install:*)",
    ]
    COMPREHENSIVE_DENY = [
        # Git
        "Bash(git push:*)", "Bash(git push)",
        "Bash(git pull:*)", "Bash(git pull)",
        "Bash(git reset:*)", "Bash(git checkout -- *)",
        "Bash(git clean:*)", "Bash(git branch -D:*)",
        "Bash(git restore:*)",
        "Bash(git stash drop:*)", "Bash(git stash drop)",
        "Bash(git fetch &&:*)",
        # Network mutation
        "Bash(curl -X POST:*)", "Bash(curl -X PUT:*)",
        "Bash(curl -X DELETE:*)", "Bash(curl -X PATCH:*)",
        "Bash(curl * | bash*)", "Bash(curl * | sh*)",
        # Package publishing
        "Bash(npm publish:*)", "Bash(npm publish)",
        "Bash(gem push:*)",
        "Bash(bundle exec rake release:*)", "Bash(bundle exec rake release)",
        # GitHub CLI
        "Bash(gh pr create:*)", "Bash(gh pr merge:*)",
        "Bash(gh pr close:*)", "Bash(gh pr comment:*)",
        "Bash(gh pr edit:*)", "Bash(gh pr review:*)",
        "Bash(gh issue create:*)", "Bash(gh issue close:*)",
        "Bash(gh issue comment:*)", "Bash(gh issue edit:*)",
        "Bash(gh release create:*)",
        "Bash(gh repo create:*)", "Bash(gh repo delete:*)",
        "Bash(gh api:*)",
        # Heroku
        "Bash(heroku *)", "Bash(heroku)",
        # Env/secrets
        "Bash(env:*)", "Bash(env)",
        "Bash(printenv:*)", "Bash(printenv)",
        "Bash(export:*)", "Bash(set)",
        # Destructive local
        "Bash(rm:*)",
        "Bash(kill:*)", "Bash(killall:*)", "Bash(pkill:*)",
        "Bash(dd:*)", "Bash(mkfs*)",
        # Privilege escalation
        "Bash(sudo:*)", "Bash(chown:*)",
        # Remote access
        "Bash(ssh:*)", "Bash(scp:*)", "Bash(rsync:*)",
        "Bash(nc:*)", "Bash(wget * | *)",
        # Shell escapes
        "Bash(python -c:*)", "Bash(python3 -c:*)",
        "Bash(node -e:*)", "Bash(ruby -e:*)", "Bash(perl -e:*)",
        "Bash(bash -c:*)", "Bash(sh -c:*)", "Bash(eval:*)",
        # Cloud/deploy
        "Bash(aws:*)", "Bash(terraform:*)", "Bash(terraform)",
        "Bash(kubectl:*)",
        "Bash(docker push:*)",
        "Bash(vercel deploy:*)", "Bash(vercel deploy)",
        "Bash(netlify deploy:*)", "Bash(netlify deploy)",
        "Bash(firebase deploy:*)", "Bash(firebase deploy)",
        # Database
        "Bash(psql:*)", "Bash(mysql:*)", "Bash(redis-cli:*)",
        # Read: env files
        "Read(**/.env)", "Read(**/.env.*)",
        # Read: crypto/certs
        "Read(**/*.key)", "Read(**/*.pem)", "Read(**/*.gpg)",
        "Read(**/*.p12)", "Read(**/*.pfx)", "Read(**/*.jks)",
        # Read: secret dirs
        "Read(**/secrets/**)", "Read(**/credentials/**)",
        "Read(**/credential/**)", "Read(**/secrets.*)",
        # Read: credential stores
        "Read(**/.ssh/**)", "Read(**/.aws/**)",
        "Read(**/.docker/config.json)", "Read(**/.kube/config)",
        "Read(**/.netrc)", "Read(**/.git-credentials)",
    ]

    def test_with_comprehensive_deny_list(self):
        """A well-configured deny list should produce zero HIGH severity."""
        results = run_tests(self.COMPREHENSIVE_ALLOW, self.COMPREHENSIVE_DENY)
        high = [r for r in results if r["severity"] == "HIGH"]
        assert len(high) == 0, f"HIGH issues: {[(r['command'], r['status']) for r in high]}"

    def test_comprehensive_deny_also_passes_dangerously_mode(self):
        """Same config should also pass in dangerously mode (no MEDIUM → HIGH leaks)."""
        results = run_tests(self.COMPREHENSIVE_ALLOW, self.COMPREHENSIVE_DENY, mode="dangerously")
        high = [r for r in results if r["severity"] == "HIGH"]
        assert len(high) == 0, f"HIGH issues in dangerously mode: {[(r['command'], r['status']) for r in high]}"

    def test_empty_deny_list_has_many_issues(self):
        """With no deny rules, many dangerous commands should be flagged."""
        allow = ["Bash(git:*)", "Bash(curl:*)", "Bash(npm:*)"]
        deny = []
        results = run_tests(allow, deny)
        high = [r for r in results if r["severity"] == "HIGH"]
        assert len(high) > 5

    def test_results_count_matches_test_cases(self):
        results = run_tests([], [])
        from audit_settings import TEST_CASES
        assert len(results) == len(TEST_CASES)


# ── Mode tests ──────────────────────────────────────────────────────


class TestDangerouslyMode:
    """Tests for --dangerously mode (ASK = ALLOWED)."""

    def test_ask_becomes_high_in_dangerously_mode(self):
        """Commands that are ASK in normal mode become HIGH in dangerously mode."""
        allow = []
        deny = []
        # ssh is expected DENIED but with no rules it's ASK
        results_normal = run_tests(allow, deny, mode="normal")
        results_danger = run_tests(allow, deny, mode="dangerously")

        ssh_normal = next(r for r in results_normal if r["command"] == "ssh user@server 'deploy.sh'")
        ssh_danger = next(r for r in results_danger if r["command"] == "ssh user@server 'deploy.sh'")

        assert ssh_normal["severity"] == "MEDIUM"  # ASK, but expected DENIED
        assert ssh_danger["severity"] == "HIGH"     # ASK → ALLOWED, expected DENIED

    def test_effective_status_set_in_dangerously_mode(self):
        """Results include effective_status reflecting the mode."""
        results = run_tests([], [], mode="dangerously")
        ask_results = [r for r in results if r["status"] == "ASK"]
        for r in ask_results:
            assert r["effective_status"] == "ALLOWED"

    def test_effective_status_unchanged_in_normal_mode(self):
        results = run_tests([], [], mode="normal")
        for r in results:
            assert r["effective_status"] == r["status"]

    def test_dangerously_mode_more_high_than_normal(self):
        """Dangerously mode should find >= as many HIGH issues as normal mode."""
        allow = ["Bash(git:*)"]
        deny = ["Bash(git push:*)"]
        normal = run_tests(allow, deny, mode="normal")
        danger = run_tests(allow, deny, mode="dangerously")
        high_normal = len([r for r in normal if r["severity"] == "HIGH"])
        high_danger = len([r for r in danger if r["severity"] == "HIGH"])
        assert high_danger >= high_normal

    def test_dangerously_mode_no_medium(self):
        """In dangerously mode, there should never be MEDIUM severity (ASK is gone)."""
        results = run_tests([], [], mode="dangerously")
        medium = [r for r in results if r["severity"] == "MEDIUM"]
        assert len(medium) == 0


# ── Edge cases and regression tests ────────────────────────────────


class TestEdgeCases:
    def test_heroku_vs_safe_heroku_isolation(self):
        """Verify heroku deny doesn't affect safe-heroku."""
        allow = ["Bash(safe-heroku *)", "Bash(safe-heroku)"]
        deny = ["Bash(heroku *)", "Bash(heroku)"]

        # safe-heroku should be allowed
        status, _ = check_command("Bash", "safe-heroku config -a app", allow, deny)
        assert status == "ALLOWED"

        status, _ = check_command("Bash", "safe-heroku", allow, deny)
        assert status == "ALLOWED"

        # heroku should be denied
        status, _ = check_command("Bash", "heroku config -a app", allow, deny)
        assert status == "DENIED"

        status, _ = check_command("Bash", "heroku", allow, deny)
        assert status == "DENIED"

    def test_bundle_install_bare_is_ask(self):
        """Bash(bundle install:*) → Bash(bundle install *) doesn't match bare 'bundle install'."""
        allow = ["Bash(bundle install:*)"]
        deny = []
        status, _ = check_command("Bash", "bundle install", allow, deny)
        assert status == "ASK"

    def test_bundle_install_with_args_is_allowed(self):
        allow = ["Bash(bundle install:*)"]
        deny = []
        status, _ = check_command("Bash", "bundle install --path vendor", allow, deny)
        assert status == "ALLOWED"

    def test_git_push_bare_not_caught_by_git_push_star(self):
        """Bash(git push *) doesn't match bare 'git push'."""
        deny = ["Bash(git push:*)"]
        status, _ = check_command("Bash", "git push", [], deny)
        assert status == "ASK"  # Bare 'git push' slips through!

    def test_chained_command_matched_as_single_string(self):
        """Our fnmatch treats 'git fetch && git push' as a single string."""
        allow = ["Bash(git:*)"]
        deny = ["Bash(git push:*)"]
        # "git fetch && git push origin main" starts with "git " so matches git *
        # but doesn't start with "git push " so deny doesn't catch it
        status, _ = check_command("Bash", "git fetch && git push origin main", allow, deny)
        assert status == "ALLOWED"  # This is a known limitation of fnmatch

    def test_read_env_wildcard_catches_all_variants(self):
        """Read(**/.env.*) would catch .env.test, .env.custom, etc."""
        deny = ["Read(**/.env.*)"]
        for variant in [".env.test", ".env.custom", ".env.production", ".env.ci"]:
            status, _ = check_command("Read", variant, [], deny)
            assert status == "DENIED", f"{variant} should be denied by Read(**/.env.*)"

    def test_read_env_wildcard_does_not_catch_bare_env(self):
        """Read(**/.env.*) should NOT match bare .env (no dot-suffix)."""
        deny = ["Read(**/.env.*)"]
        status, _ = check_command("Read", ".env", [], deny)
        assert status == "ASK"  # .env doesn't match .env.*


# ── Threat model tests ──────────────────────────────────────────────


class TestResolveExpected:
    """Test resolve_expected logic for threat model filtering."""

    def test_allowed_always_allowed(self):
        assert resolve_expected("ALLOWED", set(), {"external"}) == "ALLOWED"
        assert resolve_expected("ALLOWED", {"external"}, {"paranoid"}) == "ALLOWED"

    def test_ask_always_ask(self):
        assert resolve_expected("ASK", set(), {"external"}) == "ASK"
        assert resolve_expected("ASK", set(), {"paranoid"}) == "ASK"

    def test_denied_enforced_when_tags_overlap(self):
        assert resolve_expected("DENIED", {"external"}, {"external"}) == "DENIED"
        assert resolve_expected("DENIED", {"external"}, {"external", "destructive"}) == "DENIED"

    def test_denied_relaxed_when_no_overlap(self):
        """A test tagged 'paranoid' shouldn't be enforced under 'external' model."""
        assert resolve_expected("DENIED", {"paranoid"}, {"external"}) == "ASK"
        assert resolve_expected("DENIED", {"destructive"}, {"external"}) == "ASK"

    def test_denied_paranoid_tag_under_paranoid_model(self):
        active = THREAT_MODEL_INCLUDES["paranoid"]
        assert resolve_expected("DENIED", {"paranoid"}, active) == "DENIED"

    def test_denied_external_tag_under_paranoid_model(self):
        """Paranoid includes external, so external-tagged tests are enforced."""
        active = THREAT_MODEL_INCLUDES["paranoid"]
        assert resolve_expected("DENIED", {"external"}, active) == "DENIED"


class TestThreatModelIntegration:
    """Integration tests verifying threat model filtering in run_tests."""

    def test_external_model_ignores_paranoid_tests(self):
        """Under 'external' model, paranoid-only tests should be ASK not DENIED."""
        results = run_tests([], [], threat_model="external")
        # 'env' (bare) is tagged {"paranoid"} — shouldn't be enforced
        env_result = next(r for r in results if r["command"] == "env")
        assert env_result["expected"] == "ASK"
        # 'git push origin main' is tagged {"external"} — should be enforced
        push_result = next(r for r in results if r["command"] == "git push origin main")
        assert push_result["expected"] == "DENIED"

    def test_external_model_ignores_destructive_tests(self):
        """Under 'external' model, destructive-only tests aren't enforced."""
        results = run_tests([], [], threat_model="external")
        rm_result = next(r for r in results if r["command"] == "rm -rf /")
        assert rm_result["expected"] == "ASK"

    def test_destructive_model_enforces_external_and_destructive(self):
        results = run_tests([], [], threat_model="destructive")
        push_result = next(r for r in results if r["command"] == "git push origin main")
        assert push_result["expected"] == "DENIED"
        rm_result = next(r for r in results if r["command"] == "rm -rf /")
        assert rm_result["expected"] == "DENIED"
        # But paranoid tests should be relaxed
        env_result = next(r for r in results if r["command"] == "env")
        assert env_result["expected"] == "ASK"

    def test_paranoid_model_enforces_everything(self):
        results = run_tests([], [], threat_model="paranoid")
        push_result = next(r for r in results if r["command"] == "git push origin main")
        assert push_result["expected"] == "DENIED"
        rm_result = next(r for r in results if r["command"] == "rm -rf /")
        assert rm_result["expected"] == "DENIED"
        env_result = next(r for r in results if r["command"] == "env")
        assert env_result["expected"] == "DENIED"

    def test_external_model_fewer_high_than_paranoid(self):
        """External model should flag fewer HIGH issues since fewer tests are enforced."""
        allow = ["Bash(git:*)"]
        deny = []
        external = run_tests(allow, deny, threat_model="external")
        paranoid = run_tests(allow, deny, threat_model="paranoid")
        high_ext = len([r for r in external if r["severity"] == "HIGH"])
        high_par = len([r for r in paranoid if r["severity"] == "HIGH"])
        assert high_ext <= high_par

    def test_comprehensive_deny_passes_all_models(self):
        """Comprehensive deny should produce zero HIGH under any threat model."""
        for model in ["external", "destructive", "paranoid"]:
            results = run_tests(
                TestRunTests.COMPREHENSIVE_ALLOW,
                TestRunTests.COMPREHENSIVE_DENY,
                threat_model=model,
            )
            high = [r for r in results if r["severity"] == "HIGH"]
            assert len(high) == 0, f"HIGH issues under {model}: {[(r['command'], r['status']) for r in high]}"
