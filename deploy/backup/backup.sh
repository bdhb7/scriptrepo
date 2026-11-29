#!/usr/bin/env bash
# Encrypted PostgreSQL backup with rotation.
#   docker compose --profile tools run --rm backup
#
# Writes /backups/scriptrepo-YYYYmmddTHHMMSSZ.dump.{age,gpg} (pg_dump custom format,
# encrypted before it touches the disk: plaintext is never written), plus a .sha256 file.
# Encryption (one is required):
#   BACKUP_AGE_RECIPIENTS  space-separated age public keys (age1...), or
#   /keys/recipients.txt   one age public key per line, or
#   BACKUP_GPG_RECIPIENT   key id / email of a public key in /keys/*.asc
# Rotation (grandfather-father-son): keep the newest backup of each of the last
# BACKUP_KEEP_DAILY days, BACKUP_KEEP_WEEKLY ISO weeks and BACKUP_KEEP_MONTHLY months;
# delete the rest.
set -euo pipefail
umask 077

out_dir=/backups
stamp=$(date -u +%Y%m%dT%H%M%SZ)
base="$out_dir/scriptrepo-$stamp.dump"

if [[ -n "${BACKUP_AGE_RECIPIENTS:-}" ]]; then
    ext=age; age_args=()
    for r in $BACKUP_AGE_RECIPIENTS; do age_args+=(-r "$r"); done
    encrypt() { age "${age_args[@]}"; }
elif [[ -s /keys/recipients.txt ]]; then
    ext=age
    encrypt() { age -R /keys/recipients.txt; }
elif [[ -n "${BACKUP_GPG_RECIPIENT:-}" ]]; then
    ext=gpg
    export GNUPGHOME=/tmp/gnupg
    mkdir -p -m 700 "$GNUPGHOME"
    gpg --batch --quiet --import /keys/*.asc
    encrypt() { gpg --batch --yes --trust-model always --encrypt --recipient "$BACKUP_GPG_RECIPIENT"; }
else
    echo "backup: no encryption key configured (BACKUP_AGE_RECIPIENTS, /keys/recipients.txt or BACKUP_GPG_RECIPIENT)" >&2
    exit 1
fi

target="$base.$ext"
tmp="$target.partial"
trap 'rm -f "$tmp"' EXIT

pg_dump --format=custom --compress=6 --no-password | encrypt > "$tmp"
mv "$tmp" "$target"
(cd "$out_dir" && sha256sum "$(basename "$target")" > "$(basename "$target").sha256")
echo "backup: wrote $target ($(du -h "$target" | cut -f1))"

# --- rotation ---------------------------------------------------------------------------
keep_daily=${BACKUP_KEEP_DAILY:-7}
keep_weekly=${BACKUP_KEEP_WEEKLY:-4}
keep_monthly=${BACKUP_KEEP_MONTHLY:-6}

declare -A keep=() seen_day=() seen_week=() seen_month=()
days=0 weeks=0 months=0
# Newest first.
while IFS= read -r f; do
    name=$(basename "$f")
    ts=${name#scriptrepo-}; ts=${ts%%.*}             # 20250101T020000Z
    day=${ts:0:8}
    d="${day:0:4}-${day:4:2}-${day:6:2}"
    week=$(date -u -d "$d" +%G-%V)
    month=${day:0:6}
    if [[ -z "${seen_day[$day]:-}" ]] && (( days < keep_daily )); then
        seen_day[$day]=1; days=$((days + 1)); keep[$f]=1
    fi
    if [[ -z "${seen_week[$week]:-}" ]] && (( weeks < keep_weekly )); then
        seen_week[$week]=1; weeks=$((weeks + 1)); keep[$f]=1
    fi
    if [[ -z "${seen_month[$month]:-}" ]] && (( months < keep_monthly )); then
        seen_month[$month]=1; months=$((months + 1)); keep[$f]=1
    fi
done < <(ls -1 "$out_dir"/scriptrepo-*.dump.age "$out_dir"/scriptrepo-*.dump.gpg 2>/dev/null | sort -r)

for f in "$out_dir"/scriptrepo-*.dump.age "$out_dir"/scriptrepo-*.dump.gpg; do
    [[ -e "$f" ]] || continue
    if [[ -z "${keep[$f]:-}" ]]; then
        rm -f "$f" "$f.sha256"
        echo "backup: rotated out $(basename "$f")"
    fi
done
