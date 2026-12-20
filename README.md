# Linux triage collector

Copy **collect-linux-triage.sh** to an authorized Linux host and run it as root.
It uses bash 4.2 or later and the GNU tools a server install already has
(coreutils, findutils, procps, iproute2, util-linux, tar, gzip, and openssl
for encryption). It needs no third-party packages, internet access or
companion files. It performs live triage. Running it starts processes and can
add entries to the host's logs, such as a sudo line in `auth.log` or `secure`.

The repository also holds:

| File | Use |
| --- | --- |
| **invoke-remote-triage.sh** | Runs the collector on remote hosts over SSH and brings the archive back. See [Remote runs](#remote-runs). |
| **tests/test-linux-triage.sh** | Synthetic tests, plus a real run with `--real`. See [Validation](#validation-before-field-use). |

Supported: Amazon Linux 2023, RHEL, Rocky and Alma 8 and 9, Debian 11 and 12,
Ubuntu 20.04 and later, and similar distributions with GNU userland. BusyBox
systems such as Alpine are not supported. Sources whose tool is missing are
recorded as Unavailable rather than failed.

## First run

Choose an existing directory on a trusted, access-controlled evidence volume,
such as an attached EBS volume or a mounted USB disk. Replace `/mnt/evidence`
with that directory. It must not be inside `/var/log` or another collected
path. Check capacity first: the Full profile copies all of `/var/log`,
including the systemd journal, and the rendered journal export can be larger
than the journal itself. Shadow files, shell history, process environments and
logs can contain passwords, password hashes, tokens and personal information.

Run a small check on a test machine first.

```bash
sudo bash collect-linux-triage.sh -o /mnt/evidence --profile logs --no-journal-json
echo $?
```

For **system snapshots, file artifacts and all logs**, use the default Full profile.

```bash
sudo bash collect-linux-triage.sh -o /mnt/evidence --case-id IR-001 --examiner 'Analyst 1'
```

To encrypt the archive to an analyst certificate:

```bash
sudo bash collect-linux-triage.sh -o /mnt/evidence --encrypt-to-cert triage.pem
```

Each run creates a folder named after the host and UTC start time, such as
`ip-10-0-1-5-20261219T184500Z`, and then a `.tar.gz` of it with the same name.
If a run from the same second already exists, a counter such as `-2` is added.
The case ID is stored in the manifest, not the name. Record the printed
manifest, hash list and archive SHA-256 values separately in the case notes.
Check the exit code immediately and review **Summary.html** offline. The script
does not upload results.

| Exit code | Meaning |
| --- | --- |
| 0 | All sources completed without detected collection errors. Unavailable sources (tool or file not present) do not count as errors. |
| 2 | Partial collection. Review Partial, Failed and Denied sources. Usable files were retained. |
| 1 | Fatal error, such as invalid input, a write failure or failed archive creation. Check the console and any output directory. |

An **INCOMPLETE** file or a missing **Manifest.json** means collection did not
finalize. An archive failure after finalization leaves the folder intact. A
file ending in `.partial` is unfinished.

The archive is a `.tar.gz` rather than a ZIP because `zip` is not installed by
default on many server images, and tar keeps Linux owners, modes and
timestamps, which ZIP does not.

## Run time

Most sources take a second or less. The slow ones are package verification
(`rpm -Va` or `dpkg --verify`, which reads every packaged file), the SUID/SGID
and recently-changed scans (which walk local filesystems) and copying a large
`/var/log`. On a small server expect a few minutes. On a GitHub-hosted Ubuntu
VM with about 2,500 packages and 90 GB of preinstalled tools, a Full run with
`--timeout 120` took under 9 minutes, and `dpkg --verify` hit its limit and
was marked Partial. Raise `--timeout` where completeness matters more than
time, or use `--no-fs-scan` for a quicker run. Each source prints its status,
record count and duration on stderr as it finishes.

## Expected output

A Full run prints lines like these on stdout. The hashes, counts and names
will differ.

```text
Destination free space: 412.37 GiB
Evidence directory: /mnt/evidence/ip-10-0-1-5-20261219T184500Z
Manifest SHA-256: 9f489cea67621dc17c7bae5cbc8296b7b8ba26f905922fd27389562667f1351e
Hash list SHA-256: 0c1d3e4a7d2b9f2b1c0e6a8d7b5c4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b
Archive SHA-256: 39c4dacd5e35d19feee175533e2944ab92f122937c56f2274142f23a0007e926
Archive file: /mnt/evidence/ip-10-0-1-5-20261219T184500Z.tar.gz
Partial - 72 sources, 2 with errors. See Summary.html.
```

The archive lines are absent with `--no-archive`. With `--encrypt-to-cert` an
`Encrypted archive SHA-256` line follows the archive line and the archive file
ends in `.tar.gz.enc`.

The evidence directory then holds:

```text
/mnt/evidence/
├── ip-10-0-1-5-20261219T184500Z/
│   ├── Manifest.json            Run details, per-source results and file hashes
│   ├── Summary.html             One table row per source, for review offline
│   ├── SHA256SUMS               sha256sum list of every file, for sha256sum -c
│   ├── Snapshots/               Full profile only, command output as text
│   │   ├── process-list.txt, process-tree.txt
│   │   ├── process-details.txt        PID, start time, executable, SHA-256, deleted flag, cwd, command line
│   │   ├── process-open-files.txt     Every open file descriptor
│   │   ├── process-environment.txt
│   │   ├── network-sockets.txt, network-listening.txt, network-unix-sockets.txt, network-proc-net.txt
│   │   ├── network-addresses.txt, network-routes*.txt, network-rules.txt, network-neighbors.txt
│   │   ├── network-iptables.txt, network-ip6tables.txt, network-nftables.txt, network-resolver.txt
│   │   ├── users-logged-in.txt, users-w.txt, users-sessions.txt
│   │   ├── users-last.txt, users-lastb.txt, users-lastlog.txt
│   │   ├── users-passwd.txt, users-group.txt, users-ssh-directories.txt
│   │   ├── system-*.txt               Date, uname, uptime, kernel command line and taint,
│   │   │                              modules, mounts, disks, sysctl, DMI, SELinux, dmesg
│   │   ├── services-units.txt, services-unit-files.txt, services-timers.txt
│   │   ├── persistence-at-queue.txt
│   │   ├── packages-dpkg.txt or packages-rpm.txt
│   │   ├── packages-dpkg-verify.txt or packages-rpm-verify.txt
│   │   ├── containers-docker.txt, containers-docker-images.txt
│   │   ├── filesystem-temp-directories.txt   /tmp, /var/tmp, /dev/shm with hashes
│   │   ├── filesystem-suid-sgid.txt          With hashes
│   │   ├── filesystem-recently-changed.txt   Changed in the last 14 days, hashed outside /usr, /opt, /lib, /bin, /sbin
│   │   └── filesystem-bodyfile.txt           With --bodyfile only
│   ├── Artifacts/               Full profile only
│   │   ├── Files/               Copied files under their original absolute paths
│   │   │   ├── etc/...          passwd, shadow, sudoers, cron, systemd, ssh, PAM, ld.so.preload, ...
│   │   │   ├── usr/lib/systemd/system/...
│   │   │   ├── var/spool/cron/...
│   │   │   ├── root/.bash_history, root/.ssh/authorized_keys, ...
│   │   │   └── home/<user>/...
│   │   ├── DeletedExecutables/  <pid>-<name> for running programs deleted from disk
│   │   └── Metadata/<source>.tsv  Owner, mode, inode and UTC times of each source file
│   └── Logs/
│       ├── Files/var/log/...    All of /var/log, including journal/ and audit/
│       ├── Files/run/log/journal/...  Volatile journal, where used
│       ├── Metadata/<source>.tsv
│       ├── journal-boots.txt
│       └── journal.jsonl        journalctl -o json, one entry per line (UTC)
└── ip-10-0-1-5-20261219T184500Z.tar.gz   The same folder, archived after collection
```

A source that was empty, unavailable or failed outright has no file. The Logs
profile writes only the `Logs` folder.

Each source has an entry under `Results` in **Manifest.json**:

```json
{"Kind":"Snapshot","Source":"process-details","Command":"process_details",
 "StartedUTC":"2026-12-19T18:45:02.112233445Z","FinishedUTC":"2026-12-19T18:45:04.009988776Z",
 "Status":"Collected","Records":214,"ExitCode":0,"Error":null,
 "Files":[{"Path":"Snapshots/process-details.txt","Bytes":48213,"SHA256":"..."}]}
```

`Status` is one of Collected, Empty, Partial, Denied, Failed or Unavailable.
`Records` is the number of lines for command output and the number of copied
files for copies. File entries under `Artifacts/Files` and `Logs/Files` also
carry `SourcePath`. The manifest also records the host, kernel, operating
system, case ID, examiner, executing account (including the sudo caller),
whether it ran as root, the exact command line and the collector's own SHA-256.

## Options

| Option | Behavior |
| --- | --- |
| `-o`, `--output DIR` | Required. Existing evidence directory. |
| `-p`, `--profile full` | Default. Snapshots, artifacts and logs. |
| `-p`, `--profile logs` | Only `/var/log`, the volatile journal and the journal export. |
| `--no-journal-json` | Skip the rendered journal export. The raw journal files are still copied with `/var/log`. |
| `--no-fs-scan` | Skip the temp-directory, SUID/SGID and recently-changed listings, which walk local filesystems. |
| `--bodyfile` | Also write a bodyfile of every local filesystem for `mactime`. Slow on large disks. |
| `--extra-path PATH` | Also copy a file or directory, such as a web root or application log folder. Repeatable. |
| `--encrypt-to-cert PEM` | Encrypt the archive to the RSA public key (2048 bits or more) in an X.509 PEM certificate. The plain archive is replaced by `.tar.gz.enc`. The evidence folder stays unencrypted. |
| `--no-archive` | Skip the `.tar.gz`. |
| `--timeout SECONDS` | Limit for each snapshot command and scan. Default 300; package verification gets three times this. The journal export and bodyfile have no limit. A source that hits its limit keeps what it wrote and is marked Partial. |
| `--case-id`, `--examiner` | Optional labels stored in the manifest. |

## What to check

**Snapshots/** is taken first, while state is fresh. Process, socket and file
listings are taken one after another, so check process start times in
`process-details.txt` before correlating reused process IDs. A `true` in
`ExeDeleted` marks a process whose executable was deleted from disk; a copy of
it is in `Artifacts/DeletedExecutables`. Package verification
(`rpm -Va`, `dpkg --verify`) lists files that differ from what the package
installed, which can show replaced binaries. Network shares, `/proc`, `/sys`,
overlay and squashfs mounts are not walked.

**Artifacts/** holds copies of account, sudo, cron, at, systemd, init, shell
startup, loader (`ld.so.preload`), kernel module, udev, SSH, PAM, package source
and logging configuration, and for every home directory and `/root` the shell
and tool histories, shell startup files, `authorized_keys`, `known_hosts`, SSH
config, autostart and user systemd units. SSH host private keys and users'
private keys are not copied; `users-ssh-directories.txt` lists what each `.ssh`
folder holds. Copies keep the original owner, mode and modification time, and
symlinks are copied as links. Each source's metadata file records access times
as they were before the copy read the file.

**Logs/** holds all of `/var/log` byte for byte, including rotated and
compressed logs, `wtmp`, `btmp`, `lastlog`, the audit log and the persistent
journal, plus the volatile journal in `/run/log/journal`. Journal files are
copied as they are being written, so the last entries can be cut; the rendered
`journal.jsonl` reads them through journalctl. Open the copied journal later
with `journalctl -D Logs/Files/var/log/journal/<machine-id>`.

All times written by the collector are UTC. Reading files can update access
times on filesystems mounted without `noatime` or `relatime`.

The collector does not capture memory, copy whole disks, or recover deleted
files. Memory capture needs a kernel module or tool that does not ship with
distributions.

## Remote runs

`invoke-remote-triage.sh` runs the collector on one or more hosts over SSH.
Keep it in the same folder as `collect-linux-triage.sh`. The remote account
must be root or have passwordless sudo, as `ec2-user` and `ubuntu` do on EC2.

```bash
./invoke-remote-triage.sh -d ./evidence -i ~/.ssh/ir.pem ec2-user@10.0.1.5 ubuntu@10.0.1.6
./invoke-remote-triage.sh -d ./evidence -c triage.pem -o ProxyJump=bastion ec2-user@10.0.1.5 -- --case-id IR-001
```

For each host it creates a temporary folder under `/var/tmp` (`-r` to change),
copies the collector and any certificate there, runs it with sudo, streams the
archive back over the same SSH connection and compares SHA-256 values computed
on both ends. After a verified copy it deletes the remote folder, so shadow
files and logs are not left on the host. Use `-k` to keep it. Anything after
`--` goes to the collector. The console output of each host is saved next to
its archive. The script exits with 1 if any host failed, 2 if any collection
was partial, and 0 otherwise. Remote runs add SSH logon and sudo entries on the
target.

## Encrypted output

Create a key pair on the analysis machine, keep the private key there and give
the collector only the certificate:

```bash
openssl req -x509 -newkey rsa:3072 -nodes -keyout triage-key.pem -out triage.pem \
    -subj '/CN=Triage evidence' -days 365
```

The `.tar.gz.enc` file is CMS (PKCS #7) enveloped data: a random AES-256-CBC
key wrapped to the certificate with RSA-OAEP-SHA256. To decrypt and check it:

```bash
openssl cms -decrypt -binary -inform DER -in ip-10-0-1-5-20261219T184500Z.tar.gz.enc \
    -inkey triage-key.pem -recip triage.pem -out ip-10-0-1-5-20261219T184500Z.tar.gz
sha256sum ip-10-0-1-5-20261219T184500Z.tar.gz
```

Compare the result with the printed `Archive SHA-256` line. CMS enveloped data
has no integrity tag of its own, so that comparison is what detects tampering.
The evidence folder on the source host is not encrypted. Remove it once the
encrypted archive has been transferred and verified.

## Verify a transferred folder

Use an independent, trusted copy of the printed hash list digest. The check
covers listed files. It does not detect extra files or establish the
trustworthiness of the source host.

```bash
cd /cases/ip-10-0-1-5-20261219T184500Z
echo 'paste the recorded hash list SHA-256 here  SHA256SUMS' | sha256sum -c -
sha256sum -c --quiet SHA256SUMS && echo 'All files verified'
```

Use GNU `sha256sum`. A file name holding a newline or backslash is listed in
the escaped form GNU coreutils uses; the Rust coreutils `sha256sum` that newer
Ubuntu releases install by default skips such lines with a warning instead of
checking them. The hashes in Manifest.json cover every file either way.

## Validation before field use

Run the synthetic tests. They need no root access and cover partial, failed,
timed-out and unavailable sources, odd file names, copy behavior, the manifest
and hash list, archive creation and the encryption round trip:

```bash
bash tests/test-linux-triage.sh
```

On a test host, `sudo bash tests/test-linux-triage.sh --real` also runs the
real collector with both profiles and verifies its output. The GitHub Actions
workflow runs both on an Ubuntu virtual machine and in Amazon Linux 2023,
Rocky Linux 8 and 9, Debian 12 and Ubuntu 22.04 containers.

Before operational deployment, run the Full profile on each target build, such
as your EC2 AMIs, including a remote run and an encrypted run, and review
Summary.html for sources that are Denied or Failed on that build.
