# Findings

Problems encountered hardening RHEL 10 to the DISA STIG and extending the same
approach into AWS. Each is reproducible, and most are invisible to a compliance
scan.

The recurring theme: hardened systems break tooling that assumes looser
defaults, and the breakage is rarely where you would look first.

## 1. Account lockout silently fails on AD-joined hosts

`pam_faillock` configured identically via Ansible on two RHEL 10 hosts: an
AD-joined VM using the authselect `custom/hardening` profile, and a standalone
EC2 instance using the `local` profile. Identical SSG content (0.1.82-2),
identical `/etc/security/faillock.conf`, both passing SCAP validation.

On the standalone host, failed `su` attempts are recorded correctly. On the
AD-joined host, zero failures are recorded across SSH, `su`, and `sudo`.

**Everything checkable was correct on the failing host:**

- `pam_faillock.so` present in `preauth`, `authfail`, and `account` in both
  `/etc/pam.d/system-auth` and `/etc/pam.d/password-auth`
- `with-faillock` enabled in the authselect profile
- `authselect check` reports the configuration valid
- Settings applied through `/etc/security/faillock.conf`, not direct PAM edits
- SELinux context on `/var/log/faillock` corrected to `faillog_t` (finding 2)
- Directory permissions stock `755 root:root`
- The counter file's mtime updates on every authentication, proving the module
  runs — but the file stays 0 bytes

`pam_lastlog` independently reported the same failed attempts, confirming they
occurred.

The distinguishing factor is PAM stack composition. The `local` profile places
`pam_faillock.so authfail` with no intervening modules. The domain-joined stack
places it after `pam_sss.so forward_pass` and behind a `pam_usertype.so
isregular` branch (`default=1`), which can skip the `authfail` line on
local-account failures.

**Impact:** a DoD environment running AD-joined RHEL — the standard
configuration — may have a non-functional lockout control that passes every
compliance scan. The method matters as much as the result: two hosts differing
in one variable, everything else held constant, turns a suspicion into evidence.

## 2. SELinux context on the faillock directory is not persistent

Remediation creates `/var/log/faillock` with the correct `faillog_t` context,
but SELinux policy has no file-context mapping for that path. Files written
into it afterward inherit `var_log_t`, and `sshd_session_t` is denied write
access.

A plain `restorecon` makes this worse — with no policy mapping, it relabels the
directory *down* to `var_log_t`. The fix requires adding the mapping first:

```bash
semanage fcontext -a -t faillog_t "/var/log/faillock(/.*)?"
restorecon -Rv /var/log/faillock
```

This lives in the `pam_auth` role rather than as a one-time command, so every
rebuilt system gets it.

## 3. fapolicyd blocks all non-RPM software

`fapolicyd` builds its trust database from the RPM database, so anything
installed outside RPM is denied execution. This surfaced four separate times:

| Tool | Failure |
|---|---|
| `pip install pywinrm` | `PermissionError` reading the installed module |
| Ansible Galaxy collections | `EPERM` reading `ansible/posix/plugins/modules/sysctl.py` |
| Ansible module staging | `EPERM` transferring `AnsiballZ_setup.py` |
| `git init` | `EPERM` copying template hooks |

Every one returns `EPERM` with **no SELinux AVC**, which misdirects diagnosis
toward SELinux or file permissions.

```bash
fapolicyd-cli --file add /path/to/trust
fapolicyd-cli --update
```

Practical consequence: configuration management tooling on a hardened host must
be RPM-packaged or explicitly trusted, and that trust management belongs in the
baseline design rather than being discovered when something breaks.

A related constraint from the same baseline: STIG mounts `/home` with `noexec`,
and Ansible stages executable modules in a temp directory under the user's home
by default. `ansible.cfg` in this repo sets `local_tmp` and `remote_tmp` to
`/var/tmp/ansible` and enables `pipelining`, which streams modules over stdin
rather than writing them to disk at all.

## 4. FIPS mode breaks ed25519 SSH keys

STIG remediation enables the FIPS crypto policy. ed25519 is not FIPS-approved,
so SSH loads such keys and silently declines to offer them:

```
debug1: Skipping ssh-ed25519 key /home/user/.ssh/id_ed25519 - corresponding algorithm not in PubkeyAcceptedAlgorithms
```

The failure presents as `Permission denied (publickey)` with no indication that
the key was rejected locally rather than by the server. `ssh -vvT` is what
reveals it. RSA-4096 works.

The same policy change rotates the host's SSH host keys, invalidating every
client's `known_hosts` entry and producing a man-in-the-middle warning.

At fleet scale this means every workstation, CI runner, and Git integration
using ed25519 stops working on the day the policy is applied, and every client
raises a security warning simultaneously. That is a migration to plan for
rather than discover.

## 5. Opposite configuration precedence in sshd and sysctl

Both read drop-in files from a directory. They resolve conflicts in opposite
directions:

| Tool | Conflict resolution |
|---|---|
| `sshd` | **First** value encountered, files read in lexical order |
| `sysctl` | **Last** value encountered |

On the same machine, SCAP-generated `00-complianceascode-hardening.conf`
therefore beat this repo's `00-stig-hardening.conf` for SSH, while the
`99-stig.conf` written by `kernel_params` would have beaten lower-numbered
sysctl files.

Writing the correct value is not sufficient — knowing which file wins is. The
fix was to move the generated drop-ins aside so the roles are authoritative,
then confirm the effective running configuration rather than reading files:

```bash
sshd -T | grep -i permitrootlogin
sysctl --system
```

## 6. Scoping a shared credential breaks every tool using it

Replacing `AmazonEC2FullAccess` with `iam/packer-build-policy.json` on the
`packer-build` IAM user immediately broke Terraform:

```
UnauthorizedOperation: not authorized to perform: ec2:DescribeAddresses
```

The scoped policy grants the 28 actions a Packer image build requires.
Terraform, configured against the same AWS profile, needs a different set —
including `ec2:DescribeAddresses` and `ec2:DescribeVpcAttribute`, which an
image build never calls.

Sharing a credential across tools means its permission set becomes the union of
everything any tool needs, which defeats the purpose of scoping it. The
breakage is the visible symptom of a design problem that existed before the
policy was narrowed. The correct arrangement is one identity per workload.

## 7. PowerSTIG Server 2025 content defects

`PowerSTIG 4.30.0`, `WindowsServer 2025 DC v1.1`. The configuration compiles to
a 313 KB MOF but `Test-DscConfiguration` cannot complete.

- **V-278193.c** emits a `CertificateImport` resource with null `Path` and
  `Thumbprint`, and is unreachable by both `SkipRuleType` and `SkipRule`.
  Sibling rules `.a` and `.b` skip correctly.
- Patching the MOF directly clears that, after which **V-278138**
  (`NTFSAccessEntry`) throws on a null ACE during test.

Conclusion: the 2025 content is not production-ready. An assessment would fall
back to the 2022 benchmark or DISA GPO packages.

**Operational note:** DSC's Local Configuration Manager defaults to
`ApplyAndMonitor`, which can enact a staged configuration on its own
consistency-check schedule. On a domain controller that risks cutting WinRM and
RDP unattended. Set `ApplyOnly` before staging anything.

## 8. Weighted compliance scores are a poor progress signal

Three successive AMI builds, each adding hardening:

| Build | Score |
|---|---|
| Stock RHEL 10 AMI | 47.99% |
| `kernel_params` + `pam_auth` | 50.68% |
| plus `ssh_hardening` and SELinux fcontext | 50.86% |

The third build added 17 sshd controls and fixed the faillock SELinux
labeling — 18 additional rules passing — for 0.18 points.

XCCDF weights rules by group, so a large unaddressed family dilutes every
other change. Here the 74-rule audit family dominates the denominator. The
same roles applied against a fully remediated host scored 93.68%, because
nothing was left unaddressed to absorb the weight.

A compliance percentage says little on its own. Which controls fail, and why,
is the useful artifact — and as finding 1 shows, a passing control is not
necessarily a working one.
