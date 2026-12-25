#!/usr/bin/env bash
# Installs .git/hooks/pre-commit calling scripts/privacy-scan.sh (idempotent).
set -e
root=$(git rev-parse --show-toplevel)
hook="$root/.git/hooks/pre-commit"
mkdir -p "$root/.git/hooks"
cat > "$hook" <<'H'
#!/usr/bin/env bash
# stoa privacy pre-commit (managed by scripts/install-hooks.sh)
root=$(git rev-parse --show-toplevel)
exec bash "$root/scripts/privacy-scan.sh"
H
chmod +x "$hook"
echo "installed $hook"
