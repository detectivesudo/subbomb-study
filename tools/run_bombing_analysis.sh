#!/usr/bin/env bash
#
# run_bombing_analysis.sh — one command, full pipeline.
#
#   ./run_bombing_analysis.sh ~/mail-export
#
# Accepts a directory of .eml files (nested is fine), an .mbox file, or a .zip.
# Finds every message, triages each, builds the corpus DB, and writes a report.
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${1:-}"
OUT="${2:-./bombing-analysis}"

if [[ -z "$SRC" ]]; then
    cat <<'EOF'
Usage: ./run_bombing_analysis.sh <source> [outdir]

  <source>   Directory of .eml files (searched recursively),
             an .mbox file, or a .zip archive.
  [outdir]   Where to write results (default: ./bombing-analysis)

Getting your mail out:
  Export the messages as .eml (most clients: "Save as" or "Download message"),
  or use your provider's bulk export (Proton Mail Export Tool, Google Takeout
  .mbox, Thunderbird ImportExportTools NG). Then point this script at the export.
EOF
    exit 1
fi

mkdir -p "$OUT"/{eml,reports}
WORK="$OUT/eml"

echo "==> Collecting messages from: $SRC"

if [[ "$SRC" == *.zip ]]; then
    TMP="$(mktemp -d)"
    unzip -q "$SRC" -d "$TMP"
    SRC="$TMP"
fi

if [[ -f "$SRC" && "$SRC" == *.mbox ]]; then
    echo "    mbox detected — splitting into individual messages"
    python3 - "$SRC" "$WORK" <<'PYEOF'
import mailbox, sys, pathlib
src, dst = sys.argv[1], pathlib.Path(sys.argv[2])
mb = mailbox.mbox(src)
n = 0
for i, msg in enumerate(mb):
    (dst / f"msg_{i:04d}.eml").write_bytes(msg.as_bytes())
    n += 1
print(f"    split {n} messages")
PYEOF
elif [[ -d "$SRC" ]]; then
    # Proton's export nests by folder/label; grab every .eml anywhere underneath.
    n=0
    while IFS= read -r -d '' f; do
        cp -n "$f" "$WORK/$(printf '%04d' $n)_$(basename "$f")" 2>/dev/null || true
        n=$((n+1))
    done < <(find "$SRC" -type f \( -iname '*.eml' -o -iname '*.EML' \) -print0)
    echo "    found $n .eml files"
    if [[ $n -eq 0 ]]; then
        echo "    !! No .eml files found under $SRC" >&2
        echo "       If you exported .mbox instead, pass the .mbox file directly." >&2
        exit 1
    fi
else
    echo "    !! $SRC is neither a directory, .mbox, nor .zip" >&2
    exit 1
fi

COUNT=$(find "$WORK" -name '*.eml' | wc -l | tr -d ' ')
echo "==> $COUNT messages staged"
echo

echo "==> [1/3] Per-message triage (flagging anything SUSPICIOUS or worse)"
# NOTE: eml_triage exits 1=suspicious, 2=malicious by design. Don't let `set -e`
# treat a successful *finding* as a pipeline failure.
TRIAGE_RC=0
python3 "$HERE/eml_triage.py" --batch "$WORK" \
    --jsonl "$OUT/triage.jsonl" \
    > "$OUT/reports/triage.txt" 2>&1 || TRIAGE_RC=$?
# show the summary table (everything before the full-detail dump)
sed -n '1,/^====.*$/p' "$OUT/reports/triage.txt" | head -n -1
awk '/BATCH TRIAGE|SCORE|^  [0-9]/' "$OUT/reports/triage.txt" | head -0 || true
case "$TRIAGE_RC" in
  0) echo "    -> nothing scored >= 30. Clean." ;;
  1) echo "    -> !! at least one SUSPICIOUS message. See $OUT/reports/triage.txt" ;;
  2) echo "    -> !!! at least one MALICIOUS message. READ $OUT/reports/triage.txt NOW" ;;
esac
echo

echo "==> [2/3] Building corpus database"
rm -f "$HERE/subbomb.db"
python3 "$HERE/subbomb.py" ingest "$WORK"/*.eml > "$OUT/reports/ingest.txt"
tail -1 "$OUT/reports/ingest.txt"
echo

echo "==> [3/3] Campaign analysis"
{
    python3 "$HERE/subbomb.py" stats
    echo
    python3 "$HERE/subbomb.py" attribution
    echo
    echo "=== Messages with NO opt-out path (form autoreplies) ==="
    python3 "$HERE/subbomb.py" list --no-unsub
    echo
    python3 "$HERE/subbomb.py" iocs
} | tee "$OUT/reports/campaign.txt"

python3 "$HERE/subbomb.py" export "$OUT/corpus.csv" > /dev/null
cp "$HERE/subbomb.db" "$OUT/corpus.db"

cat <<EOF

================================================================
 DONE — $COUNT messages analyzed
================================================================
  $OUT/reports/triage.txt     per-message verdicts (worst first)
  $OUT/reports/campaign.txt   ESP / timing / attribution / IOCs
  $OUT/corpus.csv             full data, one row per message
  $OUT/corpus.db              SQLite, for your own queries
  $OUT/triage.jsonl           machine-readable, one JSON per line

 WHAT TO ACTUALLY LOOK AT:
  1. Top of triage.txt — anything scoring >= 30. In a clean bombing
     run this is empty. Anything there is a possible buried phish.
  2. campaign.txt "Timing" — confirms the burst window, and flags any
     later cluster that means a NEW wave vs delayed automation.
  3. campaign.txt "Auth" — 'genuine auth failures' should be 0.
     Any non-zero is a message worth reading individually.
  4. campaign.txt "attribution" — form-submission IPs. A repeated
     IP/subnet across unrelated senders = one operator.

 Quick greps:
   grep -c doi_confirm $OUT/corpus.csv     # need no action at all
   awk -F, '{print \$X}' ...               # or just open corpus.csv
================================================================
EOF
