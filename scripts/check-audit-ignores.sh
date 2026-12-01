#!/usr/bin/env bash
# Enforce parity between the two advisory ignore lists.
#
# .cargo/audit.toml is the single source of truth (only it feeds
# `cargo audit --deny warnings`); deny.toml's [advisories].ignore is verified
# against it here. The check is pure text comparison: cargo-deny is not
# installed locally, and CI's cargo-deny run checks only licenses/bans, never
# advisories.
#
# Only ACTIVE entries are compared: quoted ids at line start in audit.toml and
# `{ id = "..." }` table entries in deny.toml. Advisory ids mentioned in prose
# comments (e.g. RUSTSEC-2026-0118/0119, RUSTSEC-2023-0071) are ignored.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AUDIT="$ROOT/.cargo/audit.toml"
DENY="$ROOT/deny.toml"

for f in "$AUDIT" "$DENY"; do
  if [[ ! -f "$f" ]]; then
    echo "check-audit-ignores: missing $f" >&2
    exit 1
  fi
done

audit_ids="$(grep -E '^[[:space:]]*"RUSTSEC-[0-9]{4}-[0-9]{4}"' "$AUDIT" | grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}' | sort -u || true)"
deny_ids="$(grep -E '^[[:space:]]*\{ id = "RUSTSEC-[0-9]{4}-[0-9]{4}"' "$DENY" | grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}' | sort -u || true)"

audit_only="$(comm -23 <(printf '%s\n' "$audit_ids") <(printf '%s\n' "$deny_ids") | grep -v '^$' || true)"
deny_only="$(comm -13 <(printf '%s\n' "$audit_ids") <(printf '%s\n' "$deny_ids") | grep -v '^$' || true)"

if [[ -n "$audit_only" || -n "$deny_only" ]]; then
  echo "check-audit-ignores: FAIL — advisory ignore sets have drifted" >&2
  if [[ -n "$audit_only" ]]; then
    echo "" >&2
    echo "audit.toml only (add to deny.toml [advisories].ignore):" >&2
    printf '%s\n' "$audit_only" >&2
  fi
  if [[ -n "$deny_only" ]]; then
    echo "" >&2
    echo "deny.toml only (remove from deny.toml or add to .cargo/audit.toml):" >&2
    printf '%s\n' "$deny_only" >&2
  fi
  exit 1
fi

echo "check-audit-ignores: OK — .cargo/audit.toml and deny.toml advisory ignores are in sync"
