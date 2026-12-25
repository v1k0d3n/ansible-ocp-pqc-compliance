#!/usr/bin/env bash
# Download an audit report that an AAP job uploaded to S3 (docs/AAP.md).
# Reads the bucket's name and keys from the bucket claim with `oc`, so
# nobody copies a key by hand. The keys are not printed, not saved, and
# not put on a command line. Changes nothing on the cluster or in the
# bucket.
# Usage: scripts/fetch-report.sh [list | <report name>]    (default: newest)
# Settings (environment): PQC_REPORT_NAMESPACE, PQC_REPORT_CLAIM,
# PQC_S3_ADDRESS, PQC_S3_REGION, PQC_REPORT_DIR.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
umask 077

NS=${PQC_REPORT_NAMESPACE:-pqc-audit}
CLAIM=${PQC_REPORT_CLAIM:-pqc-reports}
REGION=${PQC_S3_REGION:-us-east-1}
OUT=${PQC_REPORT_DIR:-reports/downloaded}
WANT=${1:-}

# Say what went wrong and what to do about it, then stop.
stop() {
  printf '\nSTOPPED: %s\n' "$1" >&2; shift
  for line in "$@"; do printf '  %s\n' "$line" >&2; done
  exit 1
}
step() { printf '%-34s' "$1"; }

for tool in oc curl unzip; do
  command -v "$tool" >/dev/null || stop "The program '$tool' is not installed." "Install it, then run this again."
done
CURL_HELP=$(curl --help all 2>/dev/null)
[[ $CURL_HELP == *--aws-sigv4* ]] ||
  stop "This curl is too old (it needs 7.75 or newer)." "Update curl, then run this again."
if command -v sha256sum >/dev/null; then SHA=(sha256sum); else SHA=(shasum -a 256); fi

step "1/6 Cluster login"
WHO=$(oc whoami 2>/dev/null) || stop "You are not logged in to the cluster." \
  "Log in:  oc login https://api.<cluster>:6443" "Then run this again."
echo "ok ($WHO)"

step "2/6 Bucket"
BUCKET=$(oc -n "$NS" get configmap "$CLAIM" -o jsonpath='{.data.BUCKET_NAME}' 2>/dev/null)
[[ -n $BUCKET ]] || stop "Cannot read the bucket claim '$CLAIM' in namespace '$NS'." \
  "Either it is somewhere else, or you may not read it." \
  "Ask the cluster administrator where the report bucket was claimed, then run:" \
  "  PQC_REPORT_NAMESPACE=<namespace> PQC_REPORT_CLAIM=<name> just fetch-report"
echo "ok"

step "3/6 Keys"
AK=$(oc -n "$NS" get secret "$CLAIM" -o go-template='{{index .data "AWS_ACCESS_KEY_ID" | base64decode}}' 2>/dev/null)
SK=$(oc -n "$NS" get secret "$CLAIM" -o go-template='{{index .data "AWS_SECRET_ACCESS_KEY" | base64decode}}' 2>/dev/null)
[[ -n $AK && -n $SK ]] || stop "You may not read the bucket's keys (Secret '$CLAIM' in namespace '$NS')." \
  "Ask the cluster administrator for that right." \
  "It is described in docs/AAP.md, 'Give a reviewer the right to download'."
echo "ok (read, not shown)"

step "4/6 Storage address"
HOST=${PQC_S3_ADDRESS:-}
[[ -n $HOST ]] || HOST=$(oc -n openshift-storage get route s3 -o jsonpath='{.spec.host}' 2>/dev/null)
[[ -n $HOST ]] || stop "Cannot find the address of the S3 storage." \
  "Ask the cluster administrator for it, then run:" \
  "  PQC_S3_ADDRESS=<address> just fetch-report"
HOST=${HOST#https://}; HOST=${HOST%%/*}
[[ $HOST != http:* ]] || stop "The address must not start with http://. Reports travel over https only."

WORK=$(mktemp -d) || exit 2
trap 'rm -rf "$WORK"' EXIT
# Trust: the system's CAs first, then the cluster's own CA. Never unverified.
CA=()
if ! curl -s -o /dev/null --max-time 20 "https://$HOST/"; then
  oc -n "$NS" get configmap kube-root-ca.crt -o jsonpath='{.data.ca\.crt}' > "$WORK/ca.crt" 2>/dev/null
  CA=(--cacert "$WORK/ca.crt")
  curl -s -o /dev/null --max-time 20 "${CA[@]}" "https://$HOST/"; rc=$?
  case $rc in
    0) ;;
    60|77) stop "Cannot verify the certificate of $HOST." \
        "Nothing was downloaded. Ask the cluster administrator which CA signs it." ;;
    *) stop "Cannot reach $HOST (curl error $rc)." \
        "Check the network or VPN, then run this again." ;;
  esac
fi
echo "ok"

# The keys go to curl on standard input, not on its command line.
s3() {
  printf 'user = "%s:%s"\n' "$AK" "$SK" |
    curl -s --max-time 300 -K - ${CA[@]+"${CA[@]}"} --aws-sigv4 "aws:amz:$REGION:s3" "$@"
}
# Turn a refusal by the storage into words.
refused() {
  local code=$1 body=$2 why
  why=$(grep -o '<Code>[^<]*</Code>' "$body" 2>/dev/null | sed 's/<[^>]*>//g' | head -1)
  case "$code:$why" in
    000:*) stop "No answer from $HOST." "Check the network or VPN, then run this again." ;;
    *:NoSuchBucket) stop "The storage has no bucket for this claim." "Tell the cluster administrator." ;;
    403:*|*:InvalidAccessKeyId|*:SignatureDoesNotMatch|*:AccessDenied)
      stop "The storage refused the keys (${why:-HTTP $code})." \
        "Tell the cluster administrator. The claim's keys may have been replaced." ;;
    *) stop "The storage answered with an error (HTTP $code ${why})." "Tell the cluster administrator." ;;
  esac
}

step "5/6 Reports in the bucket"
code=$(s3 -o "$WORK/list.xml" -w '%{http_code}' "https://$HOST/$BUCKET?list-type=2")
[[ $code == 200 ]] || refused "$code" "$WORK/list.xml"
# Oldest first: the name ends with the time of the run.
KEYS=$(grep -o '<Key>[^<]*</Key>' "$WORK/list.xml" | sed 's/<[^>]*>//g' | grep '/pqc-report-[^/]*\.zip$' |
  awk -F/ '{print $NF "|" $0}' | sort | cut -d'|' -f2)
[[ -n $KEYS ]] || stop "The bucket has no reports yet." "Run the audit job in AAP first."
COUNT=$(printf '%s\n' "$KEYS" | wc -l | tr -d ' ')
echo "ok ($COUNT)"
grep -q '<IsTruncated>true' "$WORK/list.xml" && echo "  Note: the bucket holds more than this list shows (first 1000 objects)."

if [[ $WANT == list ]]; then
  echo
  printf '%s\n' "$KEYS" | awk -F/ '{print "  " $NF}'
  echo
  echo "The last one is the newest. Download it:   just fetch-report"
  echo "Download another one:                      just fetch-report <name from the list>"
  exit 0
fi

if [[ -z $WANT ]]; then
  KEY=$(printf '%s\n' "$KEYS" | tail -1)
else
  KEY=$(printf '%s\n' "$KEYS" | awk -F/ -v w="${WANT%.zip}.zip" '$NF == w' | tail -1)
  [[ -n $KEY ]] || stop "There is no report named '$WANT'." "See the names:  just fetch-report list"
fi
ZIP=${KEY##*/}
RUN=${ZIP#pqc-report-}; RUN=${RUN%.zip}
[[ $RUN =~ ^[A-Za-z0-9._-]+$ ]] || stop "Unexpected report name: $ZIP" "Nothing was downloaded."
OPENER=open; command -v open >/dev/null || OPENER=xdg-open
if [[ -e $OUT/$RUN || -e $OUT/$ZIP ]]; then
  printf '\nYou already have this report. Nothing was downloaded.\n\nOpen it:\n  %s %s\n\n' "$OPENER" "$OUT/$RUN/report.html"
  echo "To download it again, first move or delete $OUT/$RUN and $OUT/$ZIP."
  exit 0
fi

step "6/6 Download and check"
code=$(s3 -o "$WORK/$ZIP" -w '%{http_code}' "https://$HOST/$BUCKET/$KEY")
[[ $code == 200 ]] || refused "$code" "$WORK/$ZIP"
# Only files inside the run's own folder may come out of the ZIP.
OUTSIDE=$(unzip -Z1 "$WORK/$ZIP" 2>/dev/null | awk -v p="$RUN/" 'index($0, p) != 1')
if [[ -n $OUTSIDE ]]; then
  stop "The ZIP holds files outside its own folder. Do not use it." "Tell the cluster administrator."
fi
mkdir -p "$WORK/x"
if ! unzip -q "$WORK/$ZIP" -d "$WORK/x" 2>/dev/null || [[ ! -f $WORK/x/$RUN/SHA256SUMS.txt ]]; then
  stop "The download is not a report ZIP. Do not use it." "Tell the cluster administrator."
fi
FILES=$( (cd "$WORK/x/$RUN" && "${SHA[@]}" -c SHA256SUMS.txt 2>/dev/null) | grep -c ': OK$')
(cd "$WORK/x/$RUN" && "${SHA[@]}" -c SHA256SUMS.txt >/dev/null 2>&1) ||
  stop "A file in the report does not match its checksum. Do not use this report." \
    "Tell the cluster administrator."
ZIP_SUM=$("${SHA[@]}" "$WORK/$ZIP" | cut -d' ' -f1)
MANIFEST_SUM=$("${SHA[@]}" "$WORK/x/$RUN/SHA256SUMS.txt" | cut -d' ' -f1)
if ! { mkdir -p "$OUT" && mv "$WORK/$ZIP" "$OUT/$ZIP" && mv "$WORK/x/$RUN" "$OUT/$RUN"; }; then
  stop "Cannot write to $OUT." "Check the folder, then run this again."
fi
echo "ok ($FILES files match their checksums)"
unset AK SK

cat <<EOF

Report:  $OUT/$RUN/report.html
ZIP:     $OUT/$ZIP

Open it:
  $OPENER $OUT/$RUN/report.html

Proof that this is the file the job made. In AAP open the job, then
Details, then Artifacts. These two values must be the same there:
  pqc_report_zip_sha256   $ZIP_SUM
  pqc_manifest_sha256     $MANIFEST_SUM

The report describes the cluster's weak points. Keep it private.
EOF
