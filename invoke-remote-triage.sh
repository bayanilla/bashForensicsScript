#!/usr/bin/env bash
#
# invoke-remote-triage.sh - Run collect-linux-triage.sh on remote Linux hosts
# over SSH and bring the archive back.
#
# For each host it copies the collector (and certificate) to a new temporary
# folder, runs it with sudo, copies the archive back over the same SSH
# connection, compares SHA-256 values computed on both ends and then deletes
# the remote folder. Keep this file next to collect-linux-triage.sh.
#
#   ./invoke-remote-triage.sh -d ./evidence -i ~/.ssh/ir.pem ec2-user@10.0.1.5 ubuntu@10.0.1.6
#   ./invoke-remote-triage.sh -d ./evidence -c triage.pem ec2-user@10.0.1.5 -- --case-id IR-001

# System directories first, so a planted /usr/local/bin/tar or ps is not used.
PATH='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin'
export LC_ALL=C
umask 077

usage() {
    cat <<'EOF'
Usage: invoke-remote-triage.sh -d DIR [options] [user@]HOST... [-- COLLECTOR OPTIONS]

  -d, --destination DIR    Existing local directory for the archives (required).
  -i, --identity FILE      SSH private key, passed to ssh -i.
  -p, --port PORT          SSH port.
  -o, --ssh-option OPT     Extra ssh -o option, such as ProxyJump=bastion. Repeatable.
  -c, --encrypt-to-cert PEM
                           Encrypt each archive on the host to this certificate.
                           Only the certificate is sent.
  -r, --remote-parent DIR  Parent of the remote temporary folder (default /var/tmp).
  -k, --keep-remote-copy   Leave the collection on the host.
  -h, --help               Show this help.

Anything after -- goes to the collector, for example -- --profile logs --case-id IR-001.
The runner sets -o, --encrypt-to-cert and --no-archive itself.

The remote account must be root or have passwordless sudo (as the default EC2
users do). Exit codes: 0 all complete, 2 any partial, 1 any host failed.
EOF
}

HERE=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
COLLECTOR=$HERE/collect-linux-triage.sh
DEST=
CERT=
REMOTE_PARENT=/var/tmp
KEEP=0
SSH_OPTS=(-o BatchMode=yes -o ServerAliveInterval=30)
HOSTS=()
COLLECTOR_ARGS=()

while (($#)); do
    case $1 in
        -d|--destination) DEST=${2-}; shift ;;
        -i|--identity) SSH_OPTS+=(-i "${2-}"); shift ;;
        -p|--port) SSH_OPTS+=(-p "${2-}"); shift ;;
        -o|--ssh-option) SSH_OPTS+=(-o "${2-}"); shift ;;
        -c|--encrypt-to-cert) CERT=${2-}; shift ;;
        -r|--remote-parent) REMOTE_PARENT=${2-}; shift ;;
        -k|--keep-remote-copy) KEEP=1 ;;
        -h|--help) usage; exit 0 ;;
        --) shift; COLLECTOR_ARGS=("$@"); break ;;
        -*) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 1 ;;
        *) HOSTS+=("$1") ;;
    esac
    shift || { printf 'Missing value for the last option.\n' >&2; exit 1; }
done

if [[ -z $DEST || ! -d $DEST || ! -w $DEST ]]; then
    printf 'Specify an existing, writable destination with -d.\n' >&2
    exit 1
fi
if ((${#HOSTS[@]} == 0)); then
    printf 'Specify at least one host.\n' >&2
    exit 1
fi
if [[ ! -r $COLLECTOR ]]; then
    printf 'collect-linux-triage.sh must be next to this script.\n' >&2
    exit 1
fi
if [[ -n $CERT && ! -r $CERT ]]; then
    printf 'Cannot read the certificate: %s\n' "$CERT" >&2
    exit 1
fi
for arg in "${COLLECTOR_ARGS[@]}"; do
    case $arg in
        -o|--output|--encrypt-to-cert|--no-archive)
            printf 'The runner sets %s itself.\n' "$arg" >&2
            exit 1 ;;
    esac
done
DEST=$(cd -P -- "$DEST" && pwd)

CONTROL_DIR=$(mktemp -d "${TMPDIR:-/tmp}/triage-ssh.XXXXXX")
trap 'rm -rf -- "$CONTROL_DIR"' EXIT

sha256_of() { local h; h=$(sha256sum < "$1") && printf '%s' "${h%% *}"; }

# remote HOST SCRIPT [STDIN-FILE]: runs SCRIPT with bash on HOST. The script is
# sent on stdin, so arguments quoted with printf %q survive any login shell.
remote() {
    local host=$1 script=$2
    ssh "${SSH_OPTS[@]}" -o ControlMaster=auto -o "ControlPath=$CONTROL_DIR/%C" \
        -o ControlPersist=120 -- "$host" bash -s <<< "$script"
}

# Uploads a local file to a remote path through the same connection.
upload() {
    local host=$1 source=$2 target=$3
    ssh "${SSH_OPTS[@]}" -o ControlMaster=auto -o "ControlPath=$CONTROL_DIR/%C" \
        -o ControlPersist=120 -- "$host" "cat > $(printf %q "$target")" < "$source"
}

collect_host() {
    local host=$1 label sudo dir out rc archive remote_hash local_hash cmd log name
    label=${host##*@}
    label=${label//[^A-Za-z0-9_.-]/_}
    log=$DEST/$label-$(date -u '+%Y%m%dT%H%M%SZ').console.txt
    printf '== %s\n' "$host"

    if ! out=$(remote "$host" "if [ \"\$(id -u)\" = 0 ]; then echo root; elif sudo -n true 2>/dev/null; then echo sudo; else echo none; fi; mktemp -d $(printf %q "$REMOTE_PARENT")/linux-triage.XXXXXX"); then
        printf '%s: could not connect or create a remote folder.\n' "$host" >&2
        return 1
    fi
    sudo=${out%%$'\n'*}
    dir=${out#*$'\n'}
    if [[ $sudo == none ]]; then
        printf '%s: the account is not root and has no passwordless sudo.\n' "$host" >&2
        remote "$host" "rm -rf -- $(printf %q "$dir")"
        return 1
    fi
    [[ $sudo == sudo ]] && sudo='sudo -n' || sudo=''

    upload "$host" "$COLLECTOR" "$dir/collect-linux-triage.sh" || { printf '%s: upload failed.\n' "$host" >&2; return 1; }
    cmd="mkdir -- $(printf %q "$dir/out") && $sudo bash $(printf %q "$dir/collect-linux-triage.sh") -o $(printf %q "$dir/out")"
    if [[ -n $CERT ]]; then
        upload "$host" "$CERT" "$dir/triage.pem" || { printf '%s: certificate upload failed.\n' "$host" >&2; return 1; }
        cmd+=" --encrypt-to-cert $(printf %q "$dir/triage.pem")"
    fi
    local arg
    for arg in "${COLLECTOR_ARGS[@]}"; do cmd+=" $(printf %q "$arg")"; done

    out=$(remote "$host" "$cmd")
    rc=$?
    printf '%s\n' "$out" | tee "$log"
    archive=$(sed -n 's/^Archive file: //p' <<< "$out")
    if [[ -z $archive || ($rc != 0 && $rc != 2) ]]; then
        printf '%s: collection failed with exit code %s. The remote folder %s was kept.\n' "$host" "$rc" "$dir" >&2
        return 1
    fi
    name=${archive##*/}
    if [[ -e $DEST/$name ]]; then
        printf '%s: %s already exists locally.\n' "$host" "$DEST/$name" >&2
        return 1
    fi
    remote_hash=$(remote "$host" "$sudo sha256sum -- $(printf %q "$archive")")
    remote_hash=${remote_hash%% *}
    if ! ssh "${SSH_OPTS[@]}" -o ControlMaster=auto -o "ControlPath=$CONTROL_DIR/%C" -o ControlPersist=120 \
        -- "$host" "$sudo cat -- $(printf %q "$archive")" > "$DEST/$name.partial"; then
        printf '%s: download failed. The remote folder %s was kept.\n' "$host" "$dir" >&2
        return 1
    fi
    local_hash=$(sha256_of "$DEST/$name.partial")
    if [[ -z $remote_hash || $local_hash != "$remote_hash" ]]; then
        printf '%s: SHA-256 mismatch after transfer. The remote folder %s was kept.\n' "$host" "$dir" >&2
        return 1
    fi
    mv -- "$DEST/$name.partial" "$DEST/$name"
    printf 'Transferred %s (SHA-256 %s, verified on both ends)\n' "$DEST/$name" "$local_hash" | tee -a "$log"
    if ((KEEP)); then
        printf 'Remote copy kept in %s\n' "$dir"
    elif ! remote "$host" "$sudo rm -rf -- $(printf %q "$dir")"; then
        printf '%s: could not delete the remote folder %s.\n' "$host" "$dir" >&2
    fi
    return "$rc"
}

worst=0
for host in "${HOSTS[@]}"; do
    collect_host "$host"
    rc=$?
    if ((rc == 1)) || ((rc != 0 && rc != 2)); then
        worst=1
    elif ((rc == 2 && worst == 0)); then
        worst=2
    fi
done
exit "$worst"
