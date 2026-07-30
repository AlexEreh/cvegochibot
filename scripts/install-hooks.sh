#!/usr/bin/env bash
# Points git at the versioned githooks/ directory so pre-commit and
# pre-push checks run for every clone without copying files into .git/.
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

chmod +x githooks/*
git config core.hooksPath githooks

echo "Git hooks installed: core.hooksPath -> githooks/"
echo "Verify required tools are installed:"
echo "  golangci-lint: https://golangci-lint.run/welcome/install/"
echo "  gosec:         go install github.com/securego/gosec/v2/cmd/gosec@latest"
echo "  govulncheck:   go install golang.org/x/vuln/cmd/govulncheck@latest"
