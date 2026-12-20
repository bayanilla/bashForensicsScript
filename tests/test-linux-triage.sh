#!/usr/bin/env bash
#
# Synthetic tests for collect-linux-triage.sh. They need no root access and
# use fixture files, except with --real, which also runs the real collector
# on this machine (run that as root on a test host).
#
#   bash tests/test-linux-triage.sh
#   sudo bash tests/test-linux-triage.sh --real

# Single-quoted bash -c bodies, fixture variables read by the sourced collector
# and functions called indirectly are intended.
# shellcheck disable=SC2016,SC2034,SC2317

REAL=0
[[ ${1:-} == --real ]] && REAL=1

HERE=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
COLLECTOR=$HERE/../collect-linux-triage.sh
REMOTE=$HERE/../invoke-remote-triage.sh
# shellcheck source=collect-linux-triage.sh
source "$COLLECTOR"

TEST_DIR=$(mktemp -d "${TMPDIR:-/tmp}/linux-triage-test.XXXXXX")
trap 'rm -rf -- "$TEST_DIR"' EXIT
PASSED=0
FAILED=0

check() { # check DESCRIPTION COMMAND...
    local what=$1
    shift
    if "$@"; then
        PASSED=$((PASSED + 1))
    else
        FAILED=$((FAILED + 1))
        printf 'FAILED: %s\n' "$what" >&2
    fi
}

have_python() { command -v python3 >/dev/null 2>&1; }

# Prints "Kind|Source|Status|Records" for each result, one per line.
manifest_results() {
    python3 -I - "$1" <<'EOF'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
for r in m["Results"]:
    print("%s|%s|%s|%s" % (r["Kind"], r["Source"], r["Status"], r["Records"]))
print("STATUS|%s|%s|%s" % (m["Status"], m["Sources"], m["SourcesWithErrors"]))
EOF
}

manifest_has() { grep -qxF -- "$2" <<< "$1" || { printf "  got: %s\n" "$(grep -F -- "${2%|*|*}|" <<< "$1")" >&2; return 1; }; }

# --------------------------------------------------------------------------
test_json_escape() {
    json_escape $'a"b\\c\nd\te\x01f'
    check 'json escape of quotes, backslash and control characters' \
        test "$REPLY" == '"a\"b\\c\nd\te\u0001f"'
    json_escape $'caf\xc3\xa9'
    check 'valid UTF-8 kept' test "$REPLY" == $'"caf\xc3\xa9"'
    json_escape $'bad\xff'
    check 'invalid UTF-8 byte escaped' test "$REPLY" == '"bad\u00ff"'
    if have_python; then
        json_escape $'x\x7f\x1b[0m\xfe\xc3\xa9'
        check 'escaped string parses as JSON' python3 -I -c 'import json,sys; json.loads(sys.argv[1])' "$REPLY"
    fi
}

test_sums_line() {
    # Only GNU sha256sum reads escaped names. The Rust coreutils sha256sum
    # (Ubuntu 25.10 and later) skips such lines with a warning.
    if ! sha256sum --version 2>/dev/null | grep -q GNU; then
        printf 'SKIPPED: escaped names need GNU sha256sum\n' >&2
        return
    fi
    local dir=$TEST_DIR/sums name
    mkdir -p "$dir"
    for name in $'odd\nname' $'odd\nname\\x'; do
        printf 'data' > "$dir/$name"
        file_sha256 "$dir/$name"
        sums_line "$REPLY" "$name" >> "$dir/list"
    done
    check 'sha256sum -c accepts escaped names' bash -c 'cd "$1" && sha256sum -c --quiet list' _ "$dir"
}

test_evidence_dir_names() {
    local saved_date
    OUTPUT_PATH=$TEST_DIR/names
    mkdir -p "$OUTPUT_PATH"
    saved_date=$(declare -f date)
    date() { printf '20261219T184500Z\n'; }
    new_evidence_dir; local first=$RUN_NAME
    new_evidence_dir; local second=$RUN_NAME
    unset -f date
    [[ -n $saved_date ]] && eval "$saved_date"
    local host
    host=$(uname -n); host=${host%%.*}; host=${host//[^A-Za-z0-9_.-]/_}
    check 'folder named host-UTC' test "$first" == "$host-20261219T184500Z"
    check 'same-second run gets a counter' test "$second" == "$host-20261219T184500Z-2"
}

make_fixtures() {
    FIX=$TEST_DIR/fixtures
    mkdir -p "$FIX/etc/cron.d" "$FIX/home/alice/.ssh" "$FIX/logs/sub"
    printf 'root:x:0:0::/root:/bin/bash\n' > "$FIX/etc/passwd"
    printf '* * * * * root /tmp/x\n' > "$FIX/etc/cron.d/job"
    printf 'ssh-ed25519 AAAA test\n' > "$FIX/home/alice/.ssh/authorized_keys"
    printf 'PRIVATE\n' > "$FIX/home/alice/.ssh/ssh_host_ed25519_key"
    printf 'line one\nline two\n' > "$FIX/logs/auth.log"
    printf 'rotated\n' > "$FIX/logs/sub/auth.log.1"
    printf 'odd\n' > "$FIX/logs/"$'new\nline name'
    printf 'tab\n' > "$FIX/logs/"$'tab\tname \xe2\x82\xac'
    ln -s auth.log "$FIX/logs/link-to-auth"
    touch -d '2020-01-02 03:04:05 UTC' "$FIX/logs/auth.log"
}

test_synthetic_collection() {
    make_fixtures
    OUTPUT_PATH=$TEST_DIR/runs
    OUTPUT_REAL=$OUTPUT_PATH
    mkdir -p "$OUTPUT_PATH"
    PROFILE=full NO_ARCHIVE=0 ENCRYPT_CERT='' CMD_TIMEOUT=2 SOURCES=0 PROBLEMS=0
    COMMAND_LINE='test' COLLECTOR_SHA256=test
    plan_snapshots() {
        snap ok printf 'one\ntwo\n'
        snap empty true
        snap failed false
        snap partial sh -c 'echo some; echo broke >&2; exit 3'
        snap missing no-such-command-here
        snap -i /no/such/path gated printf 'x\n'
        snap -x '0 1' allowed sh -c 'echo changed; exit 1'
        snap timed-out sleep 10
        # A function of the collector, run in a child bash under its own limit.
        run_source Snapshot function-source Snapshots/function-source.txt 120 process_details
    }
    plan_artifacts() {
        copy_src Artifact Files Artifacts/Files -e 'ssh_host_*_key' -- "$FIX/etc" "$FIX/home" "$FIX/etc/passwd" /no/such/file
        copy_src Artifact Nothing Artifacts/Files -- /no/such/a /no/such/b
    }
    plan_logs() {
        copy_src Log logs Logs/Files -- "$FIX/logs"
    }
    local out rc
    out=$(collect 2>/dev/null)
    rc=$?
    check 'partial run exits 2' test "$rc" == 2
    check 'status line printed' grep -q '^Partial - 12 sources, 3 with errors' <<< "$out"
    local dir archive
    dir=$(sed -n 's/^Evidence directory: //p' <<< "$out")
    archive=$(sed -n 's/^Archive file: //p' <<< "$out")
    check 'evidence directory exists' test -d "$dir"
    check 'INCOMPLETE removed' test ! -e "$dir/INCOMPLETE"
    check 'work folder removed' test ! -e "$dir/.collector"
    check 'hash list verifies' bash -c 'cd "$1" && sha256sum -c --quiet SHA256SUMS' _ "$dir"
    local printed
    printed=$(sed -n 's/^Manifest SHA-256: //p' <<< "$out")
    file_sha256 "$dir/Manifest.json"
    check 'printed manifest digest matches' test "$printed" == "$REPLY"
    printed=$(sed -n 's/^Archive SHA-256: //p' <<< "$out")
    file_sha256 "$archive"
    check 'printed archive digest matches' test "$printed" == "$REPLY"
    check 'archive lists the folder' bash -c 'tar -tzf "$1" | grep -q "/Manifest.json$"' _ "$archive"

    local copied=$dir/Logs/Files$FIX/logs
    check 'log copied' test -f "$copied/auth.log"
    check 'mtime kept' test "$(stat -c %Y "$copied/auth.log")" == "$(stat -c %Y "$FIX/logs/auth.log")"
    check 'symlink copied as a link' test -L "$copied/link-to-auth"
    check 'odd names copied' test -f "$copied/"$'new\nline name'
    check 'host key excluded' test ! -e "$dir/Artifacts/Files$FIX/home/alice/.ssh/ssh_host_ed25519_key"
    check 'authorized_keys copied' test -f "$dir/Artifacts/Files$FIX/home/alice/.ssh/authorized_keys"
    check 'metadata lists the excluded key name? no' bash -c '! grep -q ssh_host_ "$1"' _ "$dir/Artifacts/Metadata/Files.tsv"
    check 'metadata written' grep -q "^$FIX/etc/passwd	f	" "$dir/Artifacts/Metadata/Files.tsv"
    check 'summary written' grep -q '<td>timed-out</td><td>Failed</td>' "$dir/Summary.html"

    if have_python; then
        local results
        results=$(manifest_results "$dir/Manifest.json")
        check 'manifest: ok collected' manifest_has "$results" 'Snapshot|ok|Collected|2'
        check 'manifest: empty' manifest_has "$results" 'Snapshot|empty|Empty|0'
        check 'manifest: failed' manifest_has "$results" 'Snapshot|failed|Failed|0'
        check 'manifest: partial' manifest_has "$results" 'Snapshot|partial|Partial|1'
        check 'manifest: missing command' manifest_has "$results" 'Snapshot|missing|Unavailable|0'
        check 'manifest: gated' manifest_has "$results" 'Snapshot|gated|Unavailable|0'
        check 'manifest: allowed exit code' manifest_has "$results" 'Snapshot|allowed|Collected|1'
        check 'manifest: timeout' manifest_has "$results" 'Snapshot|timed-out|Failed|0'
        check 'manifest: files' manifest_has "$results" 'Artifact|Files|Collected|3'
        check 'manifest: nothing to copy' manifest_has "$results" 'Artifact|Nothing|Empty|0'
        check 'manifest: logs' manifest_has "$results" 'Log|logs|Collected|5'
        check 'manifest: run status' manifest_has "$results" 'STATUS|Partial|12|3'
        check 'manifest: source path and hashes' python3 -I - "$dir" "$FIX" <<'EOF'
import hashlib, json, os, sys
root, fix = sys.argv[1], sys.argv[2]
m = json.load(open(os.path.join(root, "Manifest.json"), encoding="utf-8"))
files = [m["Summary"]] + [f for r in m["Results"] for f in r["Files"]]
for f in files:
    # Byte paths: Python 3.6 under LC_ALL=C cannot encode non-ASCII names.
    data = open(os.fsencode(root) + b"/" + f["Path"].encode("utf-8"), "rb").read()
    assert hashlib.sha256(data).hexdigest() == f["SHA256"], f["Path"]
    assert len(data) == f["Bytes"], f["Path"]
paths = {f.get("SourcePath") for f in files}
assert fix + "/logs/auth.log" in paths
assert fix + "/logs/new\nline name" in paths
timed = [r for r in m["Results"] if r["Source"] == "timed-out"][0]
assert timed["Error"].startswith("Timed out"), timed["Error"]
EOF
    fi
}

test_complete_run() {
    OUTPUT_PATH=$TEST_DIR/complete
    OUTPUT_REAL=$OUTPUT_PATH
    mkdir -p "$OUTPUT_PATH"
    SOURCES=0 PROBLEMS=0 NO_ARCHIVE=1 PROFILE=logs
    plan_logs() { snap ok printf 'one\n'; }
    local out rc
    out=$(collect 2>/dev/null)
    rc=$?
    check 'complete run exits 0' test "$rc" == 0
    check 'complete status line' grep -q '^Complete - 1 sources, 0 with errors' <<< "$out"
    check 'no archive with --no-archive' bash -c '! ls "$1"/*.tar.gz >/dev/null 2>&1' _ "$OUTPUT_PATH"
}

test_encryption() {
    command -v openssl >/dev/null || { printf 'SKIPPED: openssl not installed\n' >&2; return; }
    local dir=$TEST_DIR/crypto
    mkdir -p "$dir"
    openssl req -x509 -newkey rsa:3072 -nodes -keyout "$dir/key.pem" -out "$dir/cert.pem" \
        -subj '/CN=Triage test' -days 2 >/dev/null 2>&1
    head -c 200000 /dev/urandom > "$dir/plain.tar.gz"
    ENCRYPT_CERT=$dir/cert.pem
    check 'RSA certificate accepted' check_certificate
    check 'encrypt' encrypt_archive "$dir/plain.tar.gz" "$dir/plain.tar.gz.enc"
    openssl cms -decrypt -binary -inform DER -in "$dir/plain.tar.gz.enc" -inkey "$dir/key.pem" \
        -recip "$dir/cert.pem" -out "$dir/round.tar.gz" 2>/dev/null
    check 'round trip' cmp -s "$dir/plain.tar.gz" "$dir/round.tar.gz"
    # Flip a byte in the ciphertext. Either decryption fails or the digest
    # differs from the printed archive digest.
    cp "$dir/plain.tar.gz.enc" "$dir/bad.enc"
    printf '\x00' | dd of="$dir/bad.enc" bs=1 seek=150000 conv=notrunc 2>/dev/null
    rm -f "$dir/bad.tar.gz"
    openssl cms -decrypt -binary -inform DER -in "$dir/bad.enc" -inkey "$dir/key.pem" \
        -recip "$dir/cert.pem" -out "$dir/bad.tar.gz" 2>/dev/null
    check 'tampering detected by the digest' bash -c '! cmp -s "$1" "$2"' _ "$dir/plain.tar.gz" "$dir/bad.tar.gz"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/ec.key" \
        -out "$dir/ec.pem" -subj '/CN=EC' -days 2 >/dev/null 2>&1
    ENCRYPT_CERT=$dir/ec.pem
    check 'EC certificate refused' bash -c '! check_certificate 2>/dev/null'
    ENCRYPT_CERT=''
}

test_command_line() {
    local out=$TEST_DIR/cli
    mkdir -p "$out"
    check 'help exits 0' bash -c '"$@" >/dev/null' _ bash "$COLLECTOR" --help
    check 'missing -o exits 1' bash -c '"$@" >/dev/null 2>&1; test $? == 1' _ bash "$COLLECTOR"
    check 'unknown option exits 1' bash -c '"$@" >/dev/null 2>&1; test $? == 1' _ bash "$COLLECTOR" -o "$out" --bogus
    check 'bad profile exits 1' bash -c '"$@" >/dev/null 2>&1; test $? == 1' _ bash "$COLLECTOR" -o "$out" -p nope
    check 'missing directory exits 1' bash -c '"$@" >/dev/null 2>&1; test $? == 1' _ bash "$COLLECTOR" -o "$out/none"
    check 'output inside an extra path exits 1' bash -c '"$@" >/dev/null 2>&1; test $? == 1' _ \
        bash "$COLLECTOR" -o "$out" --extra-path "$TEST_DIR"
    check 'nothing was created by refused runs' test -z "$(ls -A "$out")"
    check 'remote runner help exits 0' bash -c '"$@" >/dev/null' _ bash "$REMOTE" --help
    check 'remote runner without hosts exits 1' bash -c '"$@" >/dev/null 2>&1; test $? == 1' _ bash "$REMOTE" -d "$out"
}

test_real_run() {
    local out=$TEST_DIR/real dir rc
    mkdir -p "$out"
    for profile in logs full; do
        local stdout
        # Progress goes to the console as it happens, so a slow step shows.
        stdout=$(bash "$COLLECTOR" -o "$out" -p "$profile" --no-journal-json --case-id TEST --timeout 120 2> >(tee "$out/$profile.err" >&2))
        rc=$?
        printf '%s\n' "$stdout"
        check "real $profile run finished (exit $rc)" test "$rc" == 0 -o "$rc" == 2
        dir=$(sed -n 's/^Evidence directory: //p' <<< "$stdout")
        check "real $profile hash list verifies" bash -c 'cd "$1" && sha256sum -c --quiet SHA256SUMS' _ "$dir"
        if have_python; then
            check "real $profile manifest parses" python3 -I -c 'import json,sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$dir/Manifest.json"
            manifest_results "$dir/Manifest.json" | grep -E '\|(Partial|Failed|Denied)\|' >&2
            # The slowest sources, to spot steps that are slow on this build.
            python3 -I - "$dir/Manifest.json" <<'EOF' >&2
import json, sys
from datetime import datetime
def t(s):
    return datetime.strptime(s[:26].rstrip("Z"), "%Y-%m-%dT%H:%M:%S.%f")
m = json.load(open(sys.argv[1], encoding="utf-8"))
rows = sorted(((t(r["FinishedUTC"]) - t(r["StartedUTC"])).total_seconds(), r["Source"]) for r in m["Results"])
for seconds, source in rows[-5:]:
    print("  %7.1fs %s" % (seconds, source))
EOF
        fi
        if [[ $profile == full ]]; then
            check 'process details snapshot written' test -s "$dir/Snapshots/process-details.txt"
            check 'passwd copied' test -f "$dir/Artifacts/Files/etc/passwd"
        fi
        if ((rc == 2)); then
            sed -n '/Partial\|Failed\|Denied/p' "$dir/Summary.html" | head -n 20 >&2
        fi
    done
}

test_json_escape
test_sums_line
test_evidence_dir_names
test_synthetic_collection
test_complete_run
test_encryption
test_command_line
((REAL)) && test_real_run

printf '%s passed, %s failed\n' "$PASSED" "$FAILED"
((FAILED == 0))
