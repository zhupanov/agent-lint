# Local agent-lint installer

This directory contains an installer script, not an invocable skill. From the
repository root, install or upgrade the latest published release in a terminal:

```bash
.claude/skills/upgrade-agent-lint/scripts/upgrade-agent-lint.sh
```

Do not run it under `sudo`. The script downloads and verifies the release as
you, using your GitHub CLI login, and uses `sudo` only for the install steps
when the install directory is not writable by you, so it asks for your
password only in that case.
