# govcloud-lab

DISA STIG hardening and compliance automation for a hybrid Windows/Linux
environment, extended into AWS with Packer, Terraform, and scoped IAM.

The target is a configuration that's as DoD-compliant as possible for a home lab: 
RHEL hosts joined to an Active Directory domain, hardened to the DISA STIG, compliance
validated by OpenSCAP, and infrastructure defined in code so an assessor can read it.

## Environment

**On-premises** — VMware Workstation, isolated network.

| Host | Role |
|---|---|
| DC01 | Windows Server 2025 — Active Directory Domain Services, DNS |
| rhel10 | RHEL 10 — domain-joined via realmd/SSSD, STIG-hardened, Ansible control node |

The RHEL host manages the Windows host over WinRM, so one control node covers
both platforms.

**AWS** — us-east-1, commercial partition. GovCloud requires a U.S. entity to
open an account, so the approach was to build the equivalent posture in
commercial AWS and understand where the two partitions differ.

## Layout

```
roles/              Hand-written Ansible roles, ~80 STIG controls
site.yml            Applies them
ansible.cfg         Temp paths and pipelining, required on a hardened host
requirements.yml    Galaxy collections the roles depend on
packer/             Builds hardened RHEL AMIs from the same roles
terraform/vpc/      Two-tier multi-AZ VPC, bastion pattern
iam/                Least-privilege policy and EC2 trust policy
docs/findings.md    Eight defects and non-obvious behaviors found along the way
```

## Results

Baseline scan against the DISA STIG profile for RHEL 10, before any
remediation:

**47.59%** — 170 passed, 267 failed (13 high, 234 medium, 16 low)

After automated remediation generated from the scan results:

**93.68%** — 3,148 tasks, 378 changes, zero failures

That result was correct and unmaintainable: over 50,000 lines of generated YAML
performing regex surgery on config files, including files that other tools
regenerate. The roles in this repository reimplement a subset of those controls
by hand.

Applied at image build time rather than to a running system:

| Build | Score |
|---|---|
| Stock RHEL 10 AMI | 47.99% |
| `kernel_params` + `pam_auth` | 50.68% |
| plus `ssh_hardening` and the SELinux fcontext fix | 50.86% |

The AMI figure is lower by design — three hand-written roles covering about 80
of 259 controls, rather than a generated playbook covering all of them. The
image is reproducible; the 93.68% host is not. [Finding 8](docs/findings.md)
explains why a weighted percentage barely moves when 18 controls are fixed.

## Roles

| Role | Controls | Approach |
|---|---|---|
| `ssh_hardening` | 17 | Single templated drop-in under `/etc/ssh/sshd_config.d/`, validated with `sshd -t` before install |
| `kernel_params` | 28 | Dictionary-driven `sysctl` applied to both the running kernel and `/etc/sysctl.d/` |
| `pam_auth` | 33 | Configures the files authselect *reads* — never edits `/etc/pam.d/*` directly, since authselect regenerates those |

Each role is applied and then verified against the scanner on a per-rule basis,
rather than assumed correct because the file looks right. Values that depart
from the STIG are set in `defaults/` with a comment explaining the deviation.

```bash
ansible-galaxy install -r requirements.yml
ansible-playbook site.yml --check --diff -K   # preview
ansible-playbook site.yml --diff -K           # apply
```

## Image pipeline

`packer/rhel10-stig.pkr.hcl` builds an AMI with the hardening already applied,
so instances are compliant at first boot rather than remediated afterward.

It uses `ansible-local`: the build instance clones this repository, installs
the collections from `requirements.yml`, and runs the roles against itself.
`ssh_hardening` runs last, since a role that breaks SSH mid-build would cut
Packer's own connection.

```bash
packer init .
packer build rhel10-stig.pkr.hcl
```

Verification is launching an instance from the resulting image and scanning it,
not trusting that the build succeeded.

## Infrastructure

`terraform/vpc/` defines a VPC at `10.0.0.0/16` with public and private subnets
across two availability zones, an internet gateway, and a single NAT gateway.

The private security group allows SSH from the bastion's *security group*
rather than an address range, so the rule survives instance replacement.
Administrative access uses SSH agent forwarding rather than copying a private
key onto the bastion — a jump box is the most exposed host in the network.

Verified by four tests: the bastion is reachable from the operator IP, the
private instance is not reachable from the internet, it is reachable from the
bastion, and `curl ifconfig.me` from it returns the NAT gateway's Elastic IP.

One NAT gateway serves both zones. That is a deliberate cost tradeoff, not a
resilient design — production multi-AZ runs one per zone.

## IAM

`iam/packer-build-policy.json` replaces `AmazonEC2FullAccess` with 28 specific
actions grouped by purpose, proven sufficient by a successful image build.
Resources remain `*`; narrowing those requires tag-based conditions and is not
done here.

`iam/ec2-trust-policy.json` lets EC2 assume a role, so an instance authenticates
to AWS with no credential file on disk. Credentials arrive through IMDSv2 and
rotate automatically.

## Findings

Hardening a system and verifying the controls actually function are different
activities. [docs/findings.md](docs/findings.md) documents eight — including an
account lockout control that passes every available check and records nothing,
isolated to its cause by controlled comparison against a second host.

## Scope

Deliberately not implemented:

- **Filesystem separation.** STIG wants separate mounts for `/var`,
  `/var/log`, `/var/log/audit`, `/tmp`, and `/var/tmp`. This cannot be done on
  a running system and is the clearest argument for golden images. Carving them
  at build time needs a second EBS volume with LVM and data migration while the
  system is using those paths; documented and understood rather than built.
- **The 74-rule audit family**, the largest remaining group of controls.
- **Permission boundaries**, which demonstrate poorly — the observable result is
  a denial, indistinguishable from any other denial.
