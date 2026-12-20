#!/usr/bin/env bash
#
# collect-linux-triage.sh - Collect local Linux incident-response evidence
# using only tools that ship with the distribution.
#
# Run as root from a trusted copy of this script. Supply an existing, trusted
# evidence directory. Each run creates a folder named after the host and UTC
# start time, then a .tar.gz of it unless --no-archive is given. Protect the
# results as sensitive data. See README.md for coverage, limitations and
# validation.
#
# Examples:
#   sudo bash collect-linux-triage.sh -o /mnt/evidence --case-id IR-001
#   sudo bash collect-linux-triage.sh -o /mnt/evidence --profile logs
#   sudo bash collect-linux-triage.sh -o /mnt/evidence --encrypt-to-cert triage.pem

# Stop early, in POSIX syntax, when started with sh, dash or an old bash.
if [ -z "${BASH_VERSINFO:-}" ] || [ "${BASH_VERSINFO:-0}" -lt 4 ] ||
    { [ "${BASH_VERSINFO:-0}" -eq 4 ] && [ "${BASH_VERSINFO[1]:-0}" -lt 2 ]; }; then
    echo 'Run this script with bash 4.2 or later, for example: sudo bash collect-linux-triage.sh -o DIR' >&2
    exit 1
fi

COLLECTOR_VERSION='1.0.0'
COLLECTOR_FILE=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/$(basename -- "${BASH_SOURCE[0]}")

# Never trust the caller's PATH, aliases or locale on a host under investigation.
# System directories first, so a planted /usr/local/bin/tar or ps is not used.
PATH='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin'
export PATH
export LC_ALL=C
# All times in listings and command output are UTC.
export TZ=UTC
unset -v CDPATH GREP_OPTIONS
umask 077

usage() {
    cat <<'EOF'
Usage: collect-linux-triage.sh -o DIR [options]

  -o, --output DIR          Existing evidence directory (required).
  -p, --profile NAME        full (default) or logs.
      --case-id TEXT        Label stored in the manifest.
      --examiner TEXT       Label stored in the manifest.
      --extra-path PATH     Also copy this file or directory. Repeatable.
      --no-journal-json     Skip the rendered journal export (raw journal files
                            are still copied with /var/log).
      --no-fs-scan          Full profile: skip the SUID/SGID, temp-directory and
                            recently-changed file listings.
      --bodyfile            Full profile: also write a bodyfile (mactime format)
                            of every local filesystem. Slow on large disks.
      --encrypt-to-cert PEM Encrypt the archive to the RSA public key in an X.509
                            certificate (2048 bits or more) with openssl cms.
      --no-archive          Skip the .tar.gz. The folder is left as is.
      --timeout SECONDS     Limit for each snapshot command (default 300).
  -h, --help                Show this help.

Exit codes: 0 complete, 2 partial collection, 1 fatal error.
EOF
}

OUTPUT_PATH=
PROFILE=full
CASE_ID=
EXAMINER=
EXTRA_PATHS=()
NO_JOURNAL_JSON=0
NO_FS_SCAN=0
BODYFILE=0
ENCRYPT_CERT=
NO_ARCHIVE=0
CMD_TIMEOUT=300

ROOT=
WORK=
OUTPUT_REAL=
PROBLEMS=0
SOURCES=0

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

utc_now() { date -u '+%Y-%m-%dT%H:%M:%S.%NZ'; }

progress() { printf '%s\n' "$*" >&2; }

# Quote a string as JSON. The result is left in REPLY to avoid a subshell.
json_escape() {
    local s=$1 out='' c i
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    s=${s//$'\t'/\\t}
    if [[ $s == *[[:cntrl:]]* ]]; then
        for ((i = 0; i < ${#s}; i++)); do
            c=${s:i:1}
            [[ $c == [[:cntrl:]] ]] && printf -v c '\\u%04x' "'$c"
            out+=$c
        done
        s=$out
    fi
    # Bytes that are not valid UTF-8 (possible in hostile file names) are
    # written as \u00XX so the manifest stays parseable.
    if [[ $s == *[$'\x80'-$'\xff']* ]] && ! printf '%s' "$s" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1; then
        out=
        for ((i = 0; i < ${#s}; i++)); do
            c=${s:i:1}
            if [[ $c == [$'\x80'-$'\xff'] ]]; then
                printf -v c '\\u%04x' "'$c"
                c=${c/\\uff/\\u00}
            fi
            out+=$c
        done
        s=$out
    fi
    REPLY="\"$s\""
}

json_or_null() {
    if [[ -n $1 ]]; then json_escape "$1"; else REPLY=null; fi
}

html_escape() {
    local s=$1
    s=${s//&/&amp;}
    s=${s//</&lt;}
    s=${s//>/&gt;}
    s=${s//\"/&quot;}
    REPLY=$s
}

# One line of a sha256sum-compatible list. Names holding a backslash or a
# newline use sha256sum's escaped form so `sha256sum -c` still works.
sums_line() {
    local hash=$1 path=$2
    if [[ $path == *[\\$'\n']* ]]; then
        path=${path//\\/\\\\}
        path=${path//$'\n'/\\n}
        printf '\\%s  %s\n' "$hash" "$path"
    else
        printf '%s  %s\n' "$hash" "$path"
    fi
}

file_sha256() {
    local h
    h=$(sha256sum < "$1") || return 1
    REPLY=${h%% *}
}

have() { command -v -- "$1" >/dev/null 2>&1; }

# Filesystems that are virtual, remote or read-only images. Walks prune them
# so a scan never touches network shares or kernel interfaces.
PRUNE_FSTYPES=(proc sysfs devtmpfs devpts cgroup cgroup2 securityfs debugfs tracefs
    pstore bpf configfs fusectl mqueue hugetlbfs autofs binfmt_misc efivarfs nsfs
    nfs nfs4 cifs smb3 smbfs 9p fuse.sshfs fuse.s3fs fuse.rclone fuse.gvfsd-fuse
    overlay squashfs iso9660)

# Builds the find arguments that prune those filesystems and the output folder.
prune_args() {
    local t
    PRUNE=( '(' -path /proc -o -path /sys )
    [[ -n $OUTPUT_REAL ]] && PRUNE+=( -o -path "$OUTPUT_REAL" )
    for t in "${PRUNE_FSTYPES[@]}"; do PRUNE+=( -o -fstype "$t" ); done
    PRUNE+=( ')' -prune -o )
}

# --------------------------------------------------------------------------
# Source results
# --------------------------------------------------------------------------

begin_source() {
    SRC_KIND=$1
    SRC_NAME=$2
    SRC_BASE=${3:-}
    SRC_START=$(utc_now)
    SRC_COMMAND=
    SRC_EXIT=
    SRC_RECORDS=0
    SRC_OUT=()
    SOURCES=$((SOURCES + 1))
    SRC_SECONDS=$SECONDS
    progress "[$SOURCES] $SRC_KIND $SRC_NAME"
}

# end_source STATUS [ERROR]
# Hashes every file under the paths in SRC_OUT and records the result.
end_source() {
    local status=$1 error=${2:-} files='' rel size path hash src entry
    for rel in "${SRC_OUT[@]}"; do
        [[ -e $ROOT/$rel ]] || continue
        while IFS=$'\t' read -r -d '' size path; do
            if ! file_sha256 "$ROOT/$path"; then
                error+="${error:+; }Could not hash $path"
                status=Partial
                continue
            fi
            hash=$REPLY
            sums_line "$hash" "$path" >> "$WORK/sums"
            json_escape "$path"; entry="{\"Path\":$REPLY,\"Bytes\":$size,\"SHA256\":\"$hash\""
            if [[ -n $SRC_BASE && $path == "$SRC_BASE"/* ]]; then
                src=/${path#"$SRC_BASE"/}
                json_escape "$src"; entry+=",\"SourcePath\":$REPLY"
            fi
            files+="${files:+,}$entry}"
        done < <(cd "$ROOT" && find "$rel" -type f -printf '%s\t%p\0')
    done
    case $status in Partial|Failed|Denied) PROBLEMS=$((PROBLEMS + 1)) ;; esac
    local j="{\"Kind\":\"$SRC_KIND\""
    json_escape "$SRC_NAME"; j+=",\"Source\":$REPLY"
    json_or_null "$SRC_COMMAND"; j+=",\"Command\":$REPLY"
    j+=",\"StartedUTC\":\"$SRC_START\",\"FinishedUTC\":\"$(utc_now)\""
    j+=",\"Status\":\"$status\",\"Records\":$SRC_RECORDS"
    j+=",\"ExitCode\":${SRC_EXIT:-null}"
    json_or_null "$error"; j+=",\"Error\":$REPLY"
    j+=",\"Files\":[$files]}"
    printf '%s\n' "$j" >> "$WORK/results"
    progress "    $status, $SRC_RECORDS records, $((SECONDS - SRC_SECONDS))s"

    local row="<tr class=\"$status\"><td>$SRC_KIND</td>"
    html_escape "$SRC_NAME"; row+="<td>$REPLY</td><td>$status</td><td>$SRC_RECORDS</td>"
    html_escape "$error"; row+="<td>$REPLY</td></tr>"
    printf '%s\n' "$row" >> "$WORK/rows"
}

# Collapse a stderr file into one short error string.
read_errors() {
    local file=$1 line out='' n=0
    while IFS= read -r line && ((n < 5)); do
        [[ -z $line ]] && continue
        out+="${out:+; }$line"
    done < "$file"
    REPLY=$out
}

# --------------------------------------------------------------------------
# Collection primitives
# --------------------------------------------------------------------------

# run_source [-i PATH] [-x CODES] KIND NAME RELPATH TIMEOUT COMMAND [ARGS...]
#   -i PATH   Skip (Unavailable) unless PATH exists.
#   -x CODES  Space-separated exit codes that still mean success, such as
#             "0 1" for rpm -Va, which exits 1 when it reports changes.
# COMMAND may be a shell function of this file. TIMEOUT 0 means no limit.
run_source() {
    local need='' ok='0'
    while :; do
        case $1 in
            -i) need=$2; shift 2 ;;
            -x) ok=$2; shift 2 ;;
            *) break ;;
        esac
    done
    local kind=$1 name=$2 rel=$3 limit=$4
    shift 4
    begin_source "$kind" "$name"
    SRC_COMMAND="$*"
    if [[ -n $need && ! -e $need ]]; then
        end_source Unavailable "$need does not exist"
        return
    fi
    if ! have "$1"; then
        end_source Unavailable "$1 is not installed"
        return
    fi
    mkdir -p -- "$ROOT/${rel%/*}"
    local out=$ROOT/$rel err=$WORK/stderr rc
    if declare -F -- "$1" >/dev/null; then
        # Shell functions get the same time limit by running in a new bash
        # that sources this file (sourcing does not start a collection).
        # shellcheck disable=SC2016 # expanded by the child bash
        timeout -k 10 "$limit" bash -c 'source "$1" && shift && "$@"' _ "$COLLECTOR_FILE" "$@" \
            > "$out" 2> "$err" < /dev/null
    else
        timeout -k 10 "$limit" "$@" > "$out" 2> "$err" < /dev/null
    fi
    rc=$?
    SRC_EXIT=$rc
    read_errors "$err"
    local error=$REPLY status
    if [[ -s $out ]]; then
        SRC_OUT=("$rel")
        SRC_RECORDS=$(wc -l < "$out")
    else
        rm -f -- "$out"
    fi
    if [[ $rc == 124 || $rc == 137 ]]; then
        error="Timed out after ${limit}s${error:+; $error}"
    fi
    if [[ " $ok " == *" $rc "* ]]; then
        if [[ -s $out ]]; then status=Collected; else status=Empty; fi
        # A successful command's warnings are kept for the analyst, but they
        # do not make the source partial.
    elif [[ -s $out ]]; then
        status=Partial
    elif grep -qi 'permission denied\|operation not permitted' "$err" 2>/dev/null; then
        status=Denied
    else
        status=Failed
        [[ -z $error ]] && error="Exited with $rc"
    fi
    end_source "$status" "$error"
}

snap() {
    local opts=()
    while [[ $1 == -i || $1 == -x ]]; do opts+=("$1" "$2"); shift 2; done
    local name=$1
    shift
    run_source "${opts[@]}" Snapshot "$name" "Snapshots/$name.txt" "$CMD_TIMEOUT" "$@"
}

# copy_src KIND NAME BASE [-e GLOB]... -- PATH...
# Copies files and symlinks below each PATH into BASE, keeping the absolute
# path, mode, owner and timestamps. Records each source file's metadata, with
# its access time from before the copy, in BASE/../Metadata/NAME.tsv.
# Missing paths are skipped. The destination is a new folder, so nothing
# that was there before is overwritten.
copy_src() {
    local kind=$1 name=$2 base=$3 excludes=() path
    shift 3
    while [[ $1 == -e ]]; do excludes+=( ! -name "$2" ); shift 2; done
    [[ $1 == -- ]] && shift
    begin_source "$kind" "$name" "$base"
    SRC_COMMAND="copy $*"
    local -A seen=()
    local paths=()
    local parent key
    for path in "$@"; do
        [[ -e $path || -L $path ]] || continue
        # /lib and /usr/lib can be the same directory. Compare real parents so
        # each file is copied once, but keep the final name so a symlink is
        # copied as a link.
        parent=$(cd -P -- "$(dirname -- "$path")" 2>/dev/null && pwd) || continue
        key=${parent%/}/${path##*/}
        [[ -n ${seen[$key]:-} ]] && continue
        seen[$key]=1
        paths+=("$key")
    done
    if ((${#paths[@]} == 0)); then
        end_source Empty
        return
    fi
    local dest=$ROOT/$base meta_rel=${base%/*}/Metadata/$name.tsv
    [[ $base != */* ]] && meta_rel=Metadata/$name.tsv
    mkdir -p -- "$dest" "$ROOT/${meta_rel%/*}"
    local meta=$ROOT/$meta_rel err=$WORK/stderr list=$WORK/list
    printf 'Path\tType\tBytes\tMode\tUID\tGID\tOwner\tGroup\tInode\tLinks\tAccessUTC\tModifyUTC\tChangeUTC\tLinkTarget\n' > "$meta"
    # Collect metadata first, so access times are read before the copy reads
    # the file. Directories are listed too.
    find "${paths[@]}" -xdev "${excludes[@]}" \
        -printf '%p\t%y\t%s\t%m\t%U\t%G\t%u\t%g\t%i\t%n\t%AY-%Am-%AdT%ATZ\t%TY-%Tm-%TdT%TTZ\t%CY-%Cm-%CdT%CTZ\t%l\n' \
        -a \( -type f -o -type l \) -fprint0 "$list" >> "$meta" 2> "$err"
    local find_rc=$?
    # A path inside another listed directory would be found twice.
    sort -zu -o "$list" "$list"
    local count
    count=$(tr -cd '\0' < "$list" | wc -c)
    if ((count > 0)); then
        # tar keeps owners, modes, timestamps, symlinks and sparse files
        # (such as lastlog), and creates the parent folders. cp --parents
        # fails on some coreutils versions.
        local owner=--no-same-owner
        ((EUID == 0)) && owner=--same-owner
        sed -z 's|^/||' "$list" > "$list.rel"
        tar -C / --null --no-recursion --sparse -T "$list.rel" -cf - 2>> "$err" |
            tar -C "$dest" -xpf - "$owner" 2>> "$err"
    fi
    SRC_OUT=("$base" "$meta_rel")
    local errors
    # A log written to during the copy is still copied; tar notes it, and
    # its closing summary line repeats the errors already counted.
    grep -v -e 'file changed as we read it' -e 'Exiting with failure status' "$err" > "$err.real"
    mv -- "$err.real" "$err"
    errors=$(grep -c . "$err")
    SRC_RECORDS=$((count - errors))
    ((SRC_RECORDS < 0)) && SRC_RECORDS=0
    read_errors "$err"
    local error=$REPLY status
    if ((errors > 0 || find_rc != 0)); then
        if ((SRC_RECORDS > 0)); then status=Partial
        elif grep -qi 'permission denied' "$err"; then status=Denied
        else status=Failed
        fi
        error="$errors errors${error:+: $error}"
    elif ((count > 0)); then
        status=Collected
    else
        status=Empty
    fi
    end_source "$status" "$error"
}

# --------------------------------------------------------------------------
# Snapshot helpers (shell functions run by snap)
# --------------------------------------------------------------------------

clean_field() {
    local s=$1
    s=${s//$'\t'/ }
    s=${s//$'\n'/ }
    s=${s//$'\r'/ }
    REPLY=$s
}

# One row per process with its executable hash, including executables that
# were deleted from disk while still running.
process_details() {
    local tick btime d pid name ppid uid key value stat fields start exe deleted hash cwd cmd
    local -A hashes=()
    tick=$(getconf CLK_TCK 2>/dev/null) || tick=100
    btime=$(awk '/^btime/ {print $2}' /proc/stat)
    printf 'PID\tPPID\tUID\tName\tStartUTC\tExe\tExeDeleted\tExeSHA256\tCwd\tCmdline\n'
    for d in /proc/[0-9]*; do
        pid=${d#/proc/}
        name='' ppid='' uid=
        while IFS=$'\t' read -r key value _; do
            case $key in
                Name:) name=$value ;;
                PPid:) ppid=$value ;;
                Uid:) uid=$value ;;
            esac
        done < "$d/status" 2>/dev/null || continue
        start=
        if stat=$(< "$d/stat") 2>/dev/null; then
            stat=${stat##*) }
            read -r -a fields <<< "$stat"
            [[ -n ${fields[19]:-} ]] && TZ=UTC printf -v start '%(%Y-%m-%dT%H:%M:%SZ)T' "$((btime + fields[19] / tick))"
        fi
        exe=$(readlink -- "$d/exe" 2>/dev/null)
        deleted=false
        hash=
        if [[ -n $exe ]]; then
            [[ $exe == *' (deleted)' ]] && deleted=true
            if [[ $deleted == false && -n ${hashes[$exe]:-} ]]; then
                hash=${hashes[$exe]}
            elif file_sha256 "$d/exe" 2>/dev/null; then
                hash=$REPLY
                [[ $deleted == false ]] && hashes[$exe]=$hash
            fi
        fi
        cwd=$(readlink -- "$d/cwd" 2>/dev/null)
        cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
        clean_field "$name"; name=$REPLY
        clean_field "$exe"; exe=$REPLY
        clean_field "$cwd"; cwd=$REPLY
        clean_field "$cmd"; cmd=$REPLY
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$pid" "$ppid" "$uid" "$name" "$start" "$exe" "$deleted" "$hash" "$cwd" "${cmd% }"
    done
    return 0
}

process_open_files() {
    printf 'FdDirectory\tFd\tTarget\n'
    find /proc/[0-9]*/fd -mindepth 1 -maxdepth 1 -printf '%h\t%f\t%l\n' 2>/dev/null
    return 0
}

process_environment() {
    local d
    for d in /proc/[0-9]*; do
        [[ -r $d/environ ]] || continue
        printf '== PID %s\n' "${d#/proc/}"
        tr '\0' '\n' < "$d/environ" 2>/dev/null
    done
    return 0
}

proc_net() {
    local f
    for f in tcp tcp6 udp udp6 raw raw6 unix packet arp route; do
        [[ -r /proc/net/$f ]] || continue
        printf '== /proc/net/%s\n' "$f"
        cat "/proc/net/$f"
    done
}

dmi_info() {
    local f
    for f in sys_vendor product_name product_version product_serial product_uuid \
        board_vendor board_name board_asset_tag chassis_asset_tag bios_vendor bios_version bios_date; do
        [[ -r /sys/class/dmi/id/$f ]] || continue
        printf '%s\t%s\n' "$f" "$(< "/sys/class/dmi/id/$f")"
    done 2>/dev/null
    return 0
}

home_directories() {
    local -A seen=()
    local home
    while IFS=: read -r _ _ _ _ _ home _; do
        [[ -z $home || $home == / || ! -d $home || -n ${seen[$home]:-} ]] && continue
        seen[$home]=1
        printf '%s\n' "$home"
    done < <(getent passwd 2>/dev/null || cat /etc/passwd)
}

ssh_key_listing() {
    local home
    printf 'Path\tBytes\tMode\tOwner\tModifyUTC\n'
    while IFS= read -r home; do
        [[ -d $home/.ssh ]] || continue
        find "$home/.ssh" -xdev -printf '%p\t%s\t%m\t%u\t%TY-%Tm-%TdT%TTZ\n' 2>/dev/null
    done < <(home_directories)
    return 0
}

file_listing_header() {
    printf 'Path\tType\tBytes\tMode\tOwner\tGroup\tAccessUTC\tModifyUTC\tChangeUTC\tSHA256\n'
}

# Lists files with metadata and hashes regular files up to 100 MiB.
# Reads NUL-terminated listing rows (path first) and prints them with the
# SHA-256 of each regular file up to MAX bytes. Files are hashed in batches by
# one sha256sum per few thousand files, which matters on hosts where a
# listing holds hundreds of thousands of files.
hash_listing() {
    local max=$1 line path type size rest rec h
    local -a rows=() wanted=()
    local -A hashes=()
    while IFS= read -r -d '' line; do
        rows+=("$line")
        path=${line%%$'\t'*}
        rest=${line#*$'\t'}
        type=${rest%%$'\t'*}
        rest=${rest#*$'\t'}
        size=${rest%%$'\t'*}
        [[ $type == f ]] && ((size <= max)) && wanted+=("$path")
    done
    if ((${#wanted[@]})); then
        while IFS= read -r -d '' rec; do
            h=${rec%%  *}
            hashes[${rec#*  }]=$h
        done < <(printf '%s\0' "${wanted[@]}" | xargs -0 -r sha256sum -z -- 2>/dev/null)
    fi
    for line in "${rows[@]}"; do
        path=${line%%$'\t'*}
        printf '%s\t%s\n' "$line" "${hashes[$path]:-}"
    done
}

listing_format='%p\t%y\t%s\t%m\t%u\t%g\t%AY-%Am-%AdT%ATZ\t%TY-%Tm-%TdT%TTZ\t%CY-%Cm-%CdT%CTZ\0'

temp_listing() {
    local dirs=() d
    for d in /tmp /var/tmp /dev/shm /run/shm; do [[ -d $d && ! -L $d ]] && dirs+=("$d"); done
    file_listing_header
    ((${#dirs[@]})) || return 0
    find "${dirs[@]}" -xdev -mindepth 1 \( -path "${OUTPUT_REAL:-/nonexistent}" -prune -o -printf "$listing_format" \) \
        2>/dev/null | hash_listing 104857600
    return 0
}

suid_listing() {
    local PRUNE
    prune_args
    file_listing_header
    find / "${PRUNE[@]}" -type f \( -perm -4000 -o -perm -2000 \) -printf "$listing_format" 2>/dev/null | hash_listing 104857600
    return 0
}

# Files changed in the last 14 days. On a host launched from a new image (a
# fresh EC2 AMI) almost every system file is "recent", so files under the
# package-managed folders are listed without hashes; rpm -Va and
# dpkg --verify cover their integrity. Files elsewhere are hashed up to 20 MiB.
recent_listing() {
    local system=() other=() d PRUNE
    prune_args
    for d in /usr /opt /lib /lib32 /lib64 /bin /sbin; do
        [[ -d $d && ! -L $d ]] && system+=("$d")
    done
    for d in /etc /boot /srv /root /home /var/www /var/spool /var/lib/systemd /tmp /var/tmp /dev/shm; do
        [[ -d $d && ! -L $d ]] && other+=("$d")
    done
    file_listing_header
    if ((${#other[@]})); then
        find "${other[@]}" "${PRUNE[@]}" \( -type f -o -type l \) \( -mtime -14 -o -ctime -14 \) \
            -printf "$listing_format" 2>/dev/null | hash_listing 20971520
    fi
    if ((${#system[@]})); then
        find "${system[@]}" "${PRUNE[@]}" \( -type f -o -type l \) \( -mtime -14 -o -ctime -14 \) \
            -printf "${listing_format%\\0}\\t\\n" 2>/dev/null
    fi
    return 0
}

# Bodyfile (The Sleuth Kit 3.x format) for mactime. Birth time is not portable
# across find versions, so it is written as 0.
bodyfile() {
    local PRUNE
    prune_args
    find / "${PRUNE[@]}" -printf '0|%p|%i|%M|%U|%G|%s|%A@|%T@|%C@|0\n' 2>/dev/null | sed 's/\.[0-9]*|/|/g'
    return 0
}

# Copies executables of running processes that were deleted from disk.
copy_deleted_executables() {
    begin_source Artifact DeletedExecutables
    SRC_COMMAND='copy /proc/<pid>/exe where the target is deleted'
    local d exe name dest=Artifacts/DeletedExecutables errors=0 error=
    for d in /proc/[0-9]*; do
        exe=$(readlink -- "$d/exe" 2>/dev/null) || continue
        [[ $exe == *' (deleted)' ]] || continue
        name=${exe% (deleted)}
        name=${name##*/}
        name=${name//[^A-Za-z0-9_.-]/_}
        mkdir -p -- "$ROOT/$dest"
        if cp -- "$d/exe" "$ROOT/$dest/${d#/proc/}-$name" 2>/dev/null; then
            SRC_RECORDS=$((SRC_RECORDS + 1))
        else
            errors=$((errors + 1))
            error+="${error:+; }Could not copy $d/exe"
        fi
    done
    SRC_OUT=("$dest")
    if ((errors)); then
        end_source Partial "$error"
    elif ((SRC_RECORDS)); then
        end_source Collected
    else
        end_source Empty
    fi
}

# --------------------------------------------------------------------------
# Collection plans. Tests replace these functions with fixtures.
# --------------------------------------------------------------------------

plan_snapshots() {
    local systemd=/run/systemd/system
    # Volatile state first.
    snap process-list ps -eww -o pid,ppid,user,uid,lstart,etimes,stat,tty,args
    snap process-tree ps -ewwH -o pid,ppid,user,args
    snap process-details process_details
    snap process-open-files process_open_files
    snap process-environment process_environment
    snap network-sockets ss -tuanpeO
    snap network-listening ss -tulnpe
    snap network-unix-sockets ss -xanp
    snap network-proc-net proc_net
    snap network-addresses ip -d address show
    snap network-routes ip route show table all
    snap network-routes-ipv6 ip -6 route show table all
    snap network-rules ip rule show
    snap network-neighbors ip neigh show
    snap network-iptables iptables-save
    snap network-ip6tables ip6tables-save
    snap network-nftables nft list ruleset
    snap -i "$systemd" network-resolver resolvectl status
    snap users-logged-in who -a
    snap users-w w
    snap -i "$systemd" users-sessions loginctl list-sessions --no-pager
    snap -i /var/log/wtmp users-last last -Fiwx
    snap -i /var/log/btmp users-lastb lastb -Fiwx
    snap -i /var/log/lastlog users-lastlog lastlog
    snap users-passwd getent passwd
    snap users-group getent group
    snap users-ssh-directories ssh_key_listing
    snap system-date date -u '+%Y-%m-%dT%H:%M:%S.%NZ'
    snap system-uname uname -a
    snap system-uptime uptime
    snap -i "$systemd" system-hostnamectl hostnamectl
    snap -i "$systemd" system-timedatectl timedatectl status
    snap system-kernel-cmdline cat /proc/cmdline
    snap system-kernel-tainted cat /proc/sys/kernel/tainted
    snap -i /proc/modules system-modules cat /proc/modules
    snap system-mounts cat /proc/self/mountinfo
    snap system-disk-usage df -PT
    snap system-block-devices lsblk -o NAME,KNAME,TYPE,SIZE,FSTYPE,UUID,MOUNTPOINT,MODEL,SERIAL
    snap system-sysctl sysctl -a
    snap system-dmi dmi_info
    snap -i /sys/fs/selinux system-selinux sestatus
    snap system-dmesg dmesg
    snap -i "$systemd" services-units systemctl list-units --all --no-pager --no-legend --plain
    snap -i "$systemd" services-unit-files systemctl list-unit-files --no-pager --no-legend
    snap -i "$systemd" services-timers systemctl list-timers --all --no-pager
    snap -i /var/spool/cron/atjobs persistence-at-queue atq
    snap -i /var/spool/at persistence-at-queue-rhel atq
    # shellcheck disable=SC2016 # dpkg-query fields, not shell variables
    snap -i /var/lib/dpkg packages-dpkg dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${Status}\n'
    snap -i /var/lib/rpm packages-rpm rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{INSTALLTIME:date}\t%{VENDOR}\n'
    # Verification reads every packaged file; give it three times the usual limit.
    run_source -i /var/lib/dpkg -x '0 1' Snapshot packages-dpkg-verify Snapshots/packages-dpkg-verify.txt \
        "$((CMD_TIMEOUT * 3))" dpkg --verify
    run_source -i /var/lib/rpm -x '0 1' Snapshot packages-rpm-verify Snapshots/packages-rpm-verify.txt \
        "$((CMD_TIMEOUT * 3))" rpm -Va
    snap -i /run/snapd.socket packages-snap snap list
    snap -i /var/run/docker.sock containers-docker docker ps -a --no-trunc
    snap -i /var/run/docker.sock containers-docker-images docker images --no-trunc --digests
    if ((!NO_FS_SCAN)); then
        snap filesystem-temp-directories temp_listing
        snap filesystem-suid-sgid suid_listing
        snap filesystem-recently-changed recent_listing
    fi
    ((BODYFILE)) && run_source Snapshot filesystem-bodyfile Snapshots/filesystem-bodyfile.txt 0 bodyfile
}

plan_artifacts() {
    local base=Artifacts/Files home homes=() user_paths=() p
    copy_deleted_executables
    copy_src Artifact System $base -- /etc/os-release /etc/lsb-release /etc/redhat-release \
        /etc/system-release /etc/debian_version /etc/hostname /etc/hosts /etc/hosts.allow \
        /etc/hosts.deny /etc/resolv.conf /etc/nsswitch.conf /etc/fstab /etc/machine-id \
        /etc/timezone /etc/localtime /etc/environment /etc/selinux/config /etc/sysctl.conf \
        /etc/sysctl.d /etc/netplan /etc/network/interfaces /etc/sysconfig/network-scripts \
        /etc/NetworkManager/system-connections
    copy_src Artifact Accounts $base -- /etc/passwd /etc/group /etc/shadow /etc/gshadow \
        /etc/sudoers /etc/sudoers.d /etc/login.defs /etc/security /etc/pam.d /etc/securetty
    copy_src Artifact ScheduledTasks $base -- /etc/crontab /etc/cron.d /etc/cron.hourly \
        /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/anacrontab /etc/cron.allow \
        /etc/cron.deny /etc/at.allow /etc/at.deny /var/spool/cron /var/spool/at /var/spool/anacron
    copy_src Artifact Services $base -- /etc/systemd /usr/lib/systemd/system /lib/systemd/system \
        /usr/local/lib/systemd /run/systemd/transient /etc/init.d /etc/init /etc/rc.local \
        /etc/rc.d/rc.local /etc/xdg/autostart
    copy_src Artifact ShellStartup $base -- /etc/profile /etc/profile.d /etc/bash.bashrc \
        /etc/bashrc /etc/zsh /etc/zshrc /etc/update-motd.d /etc/inputrc
    copy_src Artifact LoaderAndKernel $base -- /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d \
        /etc/modprobe.d /etc/modules /etc/modules-load.d /etc/udev/rules.d
    # Host private keys are credentials; only their names are listed in metadata.
    copy_src Artifact SSH $base -e 'ssh_host_*_key' -- /etc/ssh
    copy_src Artifact PackageSources $base -- /etc/apt/sources.list /etc/apt/sources.list.d \
        /etc/yum.repos.d /etc/zypp/repos.d
    copy_src Artifact LoggingConfig $base -- /etc/rsyslog.conf /etc/rsyslog.d /etc/syslog-ng \
        /etc/audit /etc/logrotate.conf /etc/logrotate.d
    mapfile -t homes < <(home_directories)
    [[ -d /root ]] && homes+=(/root)
    for home in "${homes[@]}"; do
        for p in .bash_history .zsh_history .zhistory .sh_history .history .ash_history \
            .python_history .mysql_history .psql_history .sqlite_history .node_repl_history \
            .lesshst .viminfo .wget-hsts .bashrc .bash_profile .bash_login .bash_logout .profile \
            .zshrc .zprofile .zshenv .zlogin .pam_environment .forward .ssh/authorized_keys \
            .ssh/authorized_keys2 .ssh/known_hosts .ssh/config .ssh/rc .config/autostart \
            .config/systemd/user .local/share/recently-used.xbel; do
            user_paths+=("$home/$p")
        done
    done
    copy_src Artifact UserFiles $base -- "${user_paths[@]}"
    if ((${#EXTRA_PATHS[@]})); then
        copy_src Artifact ExtraPaths $base -- "${EXTRA_PATHS[@]}"
    fi
}

plan_logs() {
    copy_src Log var-log Logs/Files -- /var/log
    copy_src Log runtime-journal Logs/Files -- /run/log/journal
    if have journalctl && [[ -d /var/log/journal || -d /run/log/journal ]]; then
        run_source Log journal-boots Logs/journal-boots.txt "$CMD_TIMEOUT" journalctl --list-boots --no-pager
        if ((!NO_JOURNAL_JSON)); then
            # No time limit: a large journal can take a long time to render.
            run_source Log journal-export Logs/journal.jsonl 0 journalctl --utc --no-pager --all -o json
        fi
    fi
}

# --------------------------------------------------------------------------
# Output: folder, manifest, archive, encryption
# --------------------------------------------------------------------------

# Creates OUTPUT/<host>-<UTC>[-N] and sets ROOT. mkdir without -p is atomic,
# so two runs in the same second never share a folder.
new_evidence_dir() {
    local host stamp name n=1
    host=$(uname -n)
    host=${host%%.*}
    host=${host//[^A-Za-z0-9_.-]/_}
    [[ -z $host ]] && host=unknown-host
    stamp=$(date -u '+%Y%m%dT%H%M%SZ')
    name=$host-$stamp
    while ! mkdir -- "$OUTPUT_PATH/$name" 2>/dev/null; do
        n=$((n + 1))
        if ((n > 99)); then
            printf 'Could not create an evidence folder in %s\n' "$OUTPUT_PATH" >&2
            return 1
        fi
        name=$host-$stamp-$n
    done
    ROOT=$OUTPUT_PATH/$name
    RUN_NAME=$name
}

collector_identity() {
    local who
    who=$(id -un 2>/dev/null)
    [[ -n ${SUDO_USER:-} ]] && who+=" (sudo from ${SUDO_USER})"
    REPLY=$who
}

write_summary() {
    local status=$1 started=$2 finished=$3 host
    html_escape "$(uname -n)"; host=$REPLY
    {
        printf '<!DOCTYPE html>\n<html><head><meta charset="utf-8"><title>Linux triage - %s</title>\n' "$host"
        printf '<style>body{font-family:sans-serif}td,th{border:1px solid #ccc;padding:2px 6px}table{border-collapse:collapse}'
        printf '.Partial,.Failed,.Denied{background:#fdd}.Unavailable,.Empty{color:#777}</style></head><body>\n'
        printf '<h1>Linux triage &mdash; %s</h1><p>%s | %s to %s</p>\n' "$host" "$status" "$started" "$finished"
        printf '<table><tr><th>Type</th><th>Source</th><th>Status</th><th>Records</th><th>Error</th></tr>\n'
        cat "$WORK/rows"
        printf '</table></body></html>\n'
    } > "$ROOT/Summary.html"
}

write_manifest() {
    local status=$1 started=$2 finished=$3 m size os='' key value nl=$'\n' summary_hash
    while IFS='=' read -r key value; do
        [[ $key == PRETTY_NAME ]] && { value=${value#\"}; os=${value%\"}; }
    done < /etc/os-release 2>/dev/null
    file_sha256 "$ROOT/Summary.html" || return 1
    summary_hash=$REPLY
    size=$(wc -c < "$ROOT/Summary.html")
    sums_line "$summary_hash" Summary.html >> "$WORK/sums"
    m="{$nl  \"Tool\": \"collect-linux-triage.sh\",$nl  \"ToolVersion\": \"$COLLECTOR_VERSION\""
    m+=",$nl  \"CollectorSHA256\": \"$COLLECTOR_SHA256\""
    json_escape "$(uname -n)"; m+=",$nl  \"Host\": $REPLY"
    json_or_null "$(hostname -f 2>/dev/null)"; m+=",$nl  \"HostFQDN\": $REPLY"
    json_escape "$(uname -srvm)"; m+=",$nl  \"Kernel\": $REPLY"
    json_or_null "$os"; m+=",$nl  \"OperatingSystem\": $REPLY"
    json_or_null "$CASE_ID"; m+=",$nl  \"CaseId\": $REPLY"
    json_or_null "$EXAMINER"; m+=",$nl  \"Examiner\": $REPLY"
    collector_identity; json_escape "$REPLY"; m+=",$nl  \"ExecutedBy\": $REPLY"
    if ((EUID == 0)); then m+=",$nl  \"RunAsRoot\": true"; else m+=",$nl  \"RunAsRoot\": false"; fi
    m+=",$nl  \"Profile\": \"$PROFILE\""
    json_escape "$COMMAND_LINE"; m+=",$nl  \"CommandLine\": $REPLY"
    m+=",$nl  \"StartedUTC\": \"$started\",$nl  \"FinishedUTC\": \"$finished\""
    m+=",$nl  \"Status\": \"$status\",$nl  \"Sources\": $SOURCES,$nl  \"SourcesWithErrors\": $PROBLEMS"
    m+=",$nl  \"Summary\": {\"Path\":\"Summary.html\",\"Bytes\":$size,\"SHA256\":\"$summary_hash\"}"
    m+=",$nl  \"Results\": ["
    local sep=$nl line
    while IFS= read -r line; do
        m+="$sep    $line"
        sep=",$nl"
    done < "$WORK/results"
    m+="$nl  ]$nl}$nl"
    printf '%s' "$m" > "$ROOT/Manifest.json"
}

encrypt_archive() {
    local input=$1 output=$2
    openssl cms -encrypt -binary -stream -outform DER -aes-256-cbc \
        -in "$input" -out "$output.partial" -recip "$ENCRYPT_CERT" \
        -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 &&
        mv -- "$output.partial" "$output"
}

check_certificate() {
    local text bits
    if ! have openssl; then
        printf 'openssl is required for --encrypt-to-cert.\n' >&2
        return 1
    fi
    if ! text=$(openssl x509 -in "$ENCRYPT_CERT" -noout -text 2>&1); then
        printf 'Not a readable PEM certificate: %s\n' "$ENCRYPT_CERT" >&2
        return 1
    fi
    if [[ $text != *rsaEncryption* ]]; then
        printf 'The certificate must hold an RSA public key.\n' >&2
        return 1
    fi
    bits=$(printf '%s\n' "$text" | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -n 1)
    if [[ -z $bits ]] || ((bits < 2048)); then
        printf 'The certificate key must be 2048 bits or more.\n' >&2
        return 1
    fi
}

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

parse_args() {
    while (($#)); do
        case $1 in
            -o|--output) OUTPUT_PATH=${2-}; shift ;;
            -p|--profile) PROFILE=${2-}; shift ;;
            --case-id) CASE_ID=${2-}; shift ;;
            --examiner) EXAMINER=${2-}; shift ;;
            --extra-path) EXTRA_PATHS+=("${2-}"); shift ;;
            --no-journal-json) NO_JOURNAL_JSON=1 ;;
            --no-fs-scan) NO_FS_SCAN=1 ;;
            --bodyfile) BODYFILE=1 ;;
            --encrypt-to-cert) ENCRYPT_CERT=${2-}; shift ;;
            --no-archive) NO_ARCHIVE=1 ;;
            --timeout) CMD_TIMEOUT=${2-}; shift ;;
            -h|--help) usage; exit 0 ;;
            *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; return 1 ;;
        esac
        shift || { printf 'Missing value for the last option.\n' >&2; return 1; }
    done
    PROFILE=${PROFILE,,}
    if [[ -z $OUTPUT_PATH ]]; then
        printf 'Specify an existing evidence directory with -o.\n' >&2
        return 1
    fi
    if [[ ! -d $OUTPUT_PATH || ! -w $OUTPUT_PATH ]]; then
        printf 'The output directory does not exist or is not writable: %s\n' "$OUTPUT_PATH" >&2
        return 1
    fi
    if [[ $PROFILE != full && $PROFILE != logs ]]; then
        printf 'The profile must be full or logs.\n' >&2
        return 1
    fi
    if [[ ! $CMD_TIMEOUT =~ ^[1-9][0-9]*$ ]]; then
        printf 'The timeout must be a positive number of seconds.\n' >&2
        return 1
    fi
    if [[ -n $ENCRYPT_CERT ]]; then
        ((NO_ARCHIVE)) && { printf '%s\n' '--encrypt-to-cert needs the archive; remove --no-archive.' >&2; return 1; }
        check_certificate || return 1
    fi
    OUTPUT_REAL=$(cd -P -- "$OUTPUT_PATH" && pwd) || return 1
    export OUTPUT_REAL
    OUTPUT_PATH=$OUTPUT_REAL
    local p
    for p in /var/log /run/log /proc /sys /dev "${EXTRA_PATHS[@]}"; do
        [[ -e $p ]] || continue
        p=$(cd -P -- "$(dirname -- "$p")" && printf '%s/%s' "$(pwd)" "$(basename -- "$p")")
        p=${p#/}
        p=/${p#/}
        if [[ $OUTPUT_REAL == "$p" || $OUTPUT_REAL == "$p"/* ]]; then
            printf 'The output directory must not be inside a collected path (%s).\n' "$p" >&2
            return 1
        fi
    done
}

collect() {
    local started finished status free
    free=$(df -Pk -- "$OUTPUT_PATH" 2>/dev/null | awk 'NR == 2 {printf "%.2f GiB", $4 / 1048576}')
    [[ -n $free ]] && printf 'Destination free space: %s\n' "$free"
    if ((EUID != 0)); then
        progress 'Warning: not running as root. Many sources will be denied and the run will be Partial.'
    fi
    new_evidence_dir || return 1
    WORK=$ROOT/.collector
    mkdir -- "$WORK" || return 1
    : > "$WORK/results"; : > "$WORK/rows"; : > "$WORK/sums"
    printf 'Collection did not finalize.\n' > "$ROOT/INCOMPLETE" || return 1
    printf 'Evidence directory: %s\n' "$ROOT"
    started=$(utc_now)

    if [[ $PROFILE == full ]]; then
        plan_snapshots
        plan_artifacts
    fi
    plan_logs

    finished=$(utc_now)
    if ((PROBLEMS)); then status=Partial; else status=Complete; fi
    write_summary "$status" "$started" "$finished" || return 1
    write_manifest "$status" "$started" "$finished" || return 1
    file_sha256 "$ROOT/Manifest.json" || return 1
    local manifest_hash=$REPLY
    sums_line "$manifest_hash" Manifest.json >> "$WORK/sums"
    mv -- "$WORK/sums" "$ROOT/SHA256SUMS" || return 1
    rm -rf -- "$WORK"
    rm -f -- "$ROOT/INCOMPLETE"
    file_sha256 "$ROOT/SHA256SUMS" || return 1
    printf 'Manifest SHA-256: %s\n' "$manifest_hash"
    printf 'Hash list SHA-256: %s\n' "$REPLY"

    if ((!NO_ARCHIVE)); then
        local archive=$OUTPUT_PATH/$RUN_NAME.tar.gz
        if ! tar -C "$OUTPUT_PATH" --numeric-owner -czf "$archive.partial" -- "$RUN_NAME" ||
            ! mv -- "$archive.partial" "$archive"; then
            printf 'Archive creation failed. The evidence folder is intact.\n' >&2
            return 1
        fi
        file_sha256 "$archive" || return 1
        printf 'Archive SHA-256: %s\n' "$REPLY"
        if [[ -n $ENCRYPT_CERT ]]; then
            if ! encrypt_archive "$archive" "$archive.enc"; then
                printf 'Encryption failed. The plain archive was kept.\n' >&2
                return 1
            fi
            rm -f -- "$archive"
            archive=$archive.enc
            file_sha256 "$archive" || return 1
            printf 'Encrypted archive SHA-256: %s\n' "$REPLY"
        fi
        printf 'Archive file: %s\n' "$archive"
    fi
    printf '%s - %s sources, %s with errors. See Summary.html.\n' "$status" "$SOURCES" "$PROBLEMS"
    [[ $status == Complete ]] && return 0
    return 2
}

main() {
    COMMAND_LINE=$(printf '%q ' "$0" "$@")
    COMMAND_LINE=${COMMAND_LINE% }
    parse_args "$@" || exit 1
    COLLECTOR_SHA256=
    file_sha256 "${BASH_SOURCE[0]}" 2>/dev/null && COLLECTOR_SHA256=$REPLY
    trap 'printf "\nInterrupted. The evidence folder is marked INCOMPLETE.\n" >&2; exit 1' INT TERM
    collect
    exit $?
}

# Running the file collects. Sourcing it (as the tests do) only defines functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
