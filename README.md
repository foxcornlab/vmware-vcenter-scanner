# `vmware-vcenter-scanner`

Detection-only per-`CVE` triage for the two unauthenticated authentication bypasses in the `VMware Directory Service` (`vmdir`) inside `VMware vCenter Server`: `CVE-2026-123890` (`VMSA-2026-0009`, `2026-11-19`, exploited as a zero-day since early `September 2026`) and `CVE-2026-123903` (`VMSA-2026-0011`, `2026-11-24`, added to `CISA KEV` on `2026-12-15` with a `2026-12-18` federal due date). Both `CVSS 9.8`, both in `KEV`, five days apart, and the `November` `9.x` builds close only the first one. This scanner grades every `vCenter` against both, separately, so `9.1.1.0200` reads `CVE-2026-123890 FIXED` / `CVE-2026-123903 VULNERABLE` instead of one false patched verdict. Nothing here sends `SRP` traffic, touches the `DCE/RPC` interface on port `2012`, sends an `LDAP` bind to `389`/`636`, or logs in.

## `What it checks`

* `CVE-2026-123890` — authentication bypass using an alternate path or channel in `vmdir`. An attacker with network access to `vCenter` abuses the `SRP-6a` authentication over `DCE/RPC` on `TCP 2012`, discloses the shared session key, and gets an authenticated session as `administrator@vsphere.local` without knowing any password. From there the attacker runs commands and pulls files through the `vmdirdbcp` `RPC` interface, including the directory database (`data.mdb`) and the `STS SAML` signing keys — which is how the `Golden SAML` follow-on works. `CVSS 3.1 9.8` (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), `CWE-288`. `Mandiant` / `Google Threat Intelligence Group` reported `ARMORY CASTLE` (formerly `UNC5221`) exploiting it as a zero-day since early `September 2026`. `CISA KEV` `2026-11-20`, due `2026-11-23`.
* `CVE-2026-123903` — improper authentication in `vmdir` (`CWE-287`, `CVSS 3.1 9.8`, same vector). A failed `LDAP SASL/SRP` bind on `TCP 389`/`636` is rejected but leaves the claimed identity's access token on the connection, so later `LDAP` operations on that connection run as the claimed user. `Broadcom` disclosed it `2026-11-24` in `VMSA-2026-0011` with no workaround; a public `PoC` appeared the same day. `CISA` added it to `KEV` on `2026-12-15`, due `2026-12-18`, forensic triage required. `Hive Pro` documented in-the-wild exploitation: a rogue `SSO` admin (`svcmon`, display name `Service Monitor`) added to the built-in `Administrators` group, the `SSO` directory dumped, and the `STS` signing key stolen.
* Companion flaws are out of scope on purpose: `VMSA-2026-0009` also fixes `SDDC Manager` and `VMware Tools` flaws, and `VMSA-2026-0011` covers `23` flaws across `ESX`, `Workstation`, `Fusion`, `Tools` and `Avi`. This scanner is about the two `vCenter` `9.8`s that are both being exploited.

Fixed versions, per the `Broadcom` advisories and `KB 326316` (primary sources). Grade per `CVE`:

| `Build` | `CVE-2026-123890` | `CVE-2026-123903` |
| --- | --- | --- |
| `vCenter 9.1.x` | `9.1.1.0200` (build `25901347`) | `9.1.2` (build `25946533`) |
| `vCenter 9.0.x` | `9.0.2.0200` (build `25901331`) | `9.0.2.0300` (build `25937208`) |
| `vCenter 8.0` | `8.0 U3m` / `8.0.3.01200` (build `25934264`) | `8.0 U3m` / `8.0.3.01200` (build `25934264`) |
| `VCF 5.x` | `5.2.5` (`vCenter 8.0 U3m` via async patching, `KB 88287`) | `5.2.5` |
| `Telco Cloud` | — | `KB 463501` |
| `vCenter 7.0` | no public patch — `Broadcom Support` (extended support only) | no public patch — `Broadcom Support` (extended support only) |
| `vCenter 6.5` / `6.7` | presume affected (`Broadcom FAQ`) | not listed — which is not the same as safe |
| `ESXi` hosts | not a `vCenter` flaw | not a `vCenter` flaw (`VMSA-2026-0011` lists separate `ESX` fixes) |

There is no workaround for either. Patching is the only fix, and the patches are cumulative: the `CVE-2026-123903` floor for your line also carries the `CVE-2026-123890` fix.

Update `1 Jan 2027`, grading unchanged: a third `vCenter` flaw, `CVE-2026-149566` (`CVSS 3.1 7.2`, authenticated `OS` command injection in the `sendmail` workflow, `VMSA-2026-0012` of `17 Dec 2026`), was added to `CISA KEV` on `30 Dec 2026`, due `2 Jan 2027`, forensic triage required. The builds this scanner grades clean for its two `CVE`s, `9.1.2` and `8.0 U3m`, are still vulnerable to `CVE-2026-149566`; never read them as clean overall. Fixed builds for that flaw are `9.1.2.0100` (`9.1.x`), `9.0.2.0400` (`9.0.x`) and `8.0 U3n` (`8.0`, including `VCF 5.x` via asynchronous patching, `KB 344935`), and `Broadcom` lists no workaround. This scanner still grades only the two `vmdir` `9.8`s; patch past its clean floor to the `VMSA-2026-0012` builds.

## `Usage`

```bash
# grade a version string (KB form, API form, or release name)
python3 vcenter_scanner.py --version "9.1.1.0200"   # 123890 FIXED, 123903 VULNERABLE
python3 vcenter_scanner.py --version "9.1.2"
python3 vcenter_scanner.py --version "8.0.3.0" --build 25600417
python3 vcenter_scanner.py --version "8.0 U3m"

# a live vCenter: one read-only RetrieveServiceContent call to /sdk,
# plus bare TCP connects to 2012 and 389/636 (sends no bytes)
python3 vcenter_scanner.py --url https://vcenter.example.com

# on the vCenter box itself (version from vpxd.log + IOC hunt)
python3 vcenter_scanner.py --local /var/log/vmware
python3 vcenter_scanner.py --local /tmp/vpxd.log

# a whole fleet at once
python3 vcenter_scanner.py --inventory-json fleet.json

# machine output / the per-CVE fixed-version tables
python3 vcenter_scanner.py --version "9.1.1.0200" --json
python3 vcenter_scanner.py --list
```

`--url` `POST`s one `RetrieveServiceContent` `SOAP` call to `/sdk` — the same read-only service description every `vSphere` client asks for first — and reads `apiType`, `version` and `build` out of the `AboutInfo` it returns. No credentials, no session, no `SRP`, no `DCE/RPC`, no `LDAP` bind. It also does bare `TCP` connects to `2012` and `389`/`636` to say whether the vulnerable services are reachable from your network position; the connects send no bytes. `--local` reads the version and build out of the `vpxd.log` startup banner and greps your logs for the published compromise signs (`BONESAW`, `SLIMSAVAGE`, `CAGEMATCH`, `SAWSNAKE`, `BEARBONES`, `LAZYBONES`, `ActiveSer.jsp`, `/tmp/123`, `sps-*@vsphere.local` accounts, the `svcmon` rogue admin from the `CVE-2026-123903` case, the `33992` listener), and looks for the webshell files on disk. `--inventory-json` takes a list of `{"host": "vc-1", "version": "9.1.1.0200"}` or `{"host": "vc-1", "url": "https://..."}` objects. Every mode reports `cve_verdicts` per `CVE` in `--json`, and the overall verdict is `VULNERABLE` if either `CVE` is open.

Exit codes: `0` fixed for both / not applicable / no IOCs, `1` vulnerable to either or compromise signs found, `2` unknown, `3` usage error.

`vCenter` ships self-signed certificates by default, so the probe skips `TLS` verification the way every `vSphere` client in a lab does. It never sends credentials over that channel — it never sends any.

## `Traps`

* The `November`-patch trap, the reason for the `2026-12-18` update. If you patched `9.1.x` to `9.1.1.0200` or `9.0.x` to `9.0.2.0200` for `CVE-2026-123890`, you are still open to `CVE-2026-123903` — patch again to `9.1.2` / `9.0.2.0300`. Only `8.0 U3m` closes both on one build, and `Broadcom`'s `FAQ` says an `8.0 U3m` box (including on `VCF 5.2.x`) does not need a second `vCenter` update for `CVE-2026-123903`. Any tool that gives you one patched verdict for a `November` `9.x` build is lying to you.
* The build-number trap. The `API` reports version `8.0.3.0` for every patch from `U3` to `U3m`, and `9.0.2.0` either side of `9.0.2.0300` — the version string alone cannot decide. Only the build number does. If you grade without a build, this scanner says `UNKNOWN` for the `CVE` it cannot decide and tells you to check `VAMI` or `vpxd.log`; it does not guess `FIXED`. (`9.1.2` is a plain release, so that one is decidable from the version alone.)
* The cross-line build trap. Build numbers do not compare across minor lines: `8.0 U2f` (build `25624321`) outranks `8.0 U3k` (build `25600417`) and is still vulnerable to both, because no fix ships on the `8.0.2` line at all. This scanner grades build against the fixed build of the same line only.
* The `7.0` trap. `vCenter 7.0` is confirmed affected by both and there is no public patch for either — `Mandiant` says `BONESAW` works against `7.x` and `8.x` alike. The only path is an extended-support build from `Broadcom Support`, or an upgrade. `6.5` / `6.7` are presumed affected by `CVE-2026-123890`; they are not listed for `CVE-2026-123903`, and this scanner grades that `UNKNOWN`, never `FIXED`.
* The patch-is-not-enough trap. Patching closes the holes, it does not undo a break-in. Both campaigns stole the `STS` signing keys, and stolen keys stay valid after the upgrade — that is what lets a `Golden SAML` follow-on forge tokens and bypass `MFA`. Patch, then rotate the `STS` keys, hunt for new `SSO` admins (`sps-*@vsphere.local`, `svcmon`) and the `33992` listener, and check the `ESXi` hosts for unknown `SSH` keys. `--local` checks the published signs for you, and no hits in the logs checked is not a clean bill. `CISA` flagged `CVE-2026-123903` for forensic triage for exactly this reason.
* The `ESXi` trap. Neither flaw is in the hypervisor; both are in the `vCenter Directory Service`. The scanner says `NOT_APPLICABLE` for `HostAgent` so you do not burn a maintenance window on the wrong box — but `VMSA-2026-0011` does carry separate `ESX` fixes, so grade hosts against that advisory, not this scanner.
* The quiet-ports trap. A vulnerable version grades `VULNERABLE` even when `TCP 2012`/`389`/`636` are not reachable from where you ran the scan. Reachability from your desk is not reachability from the management network — anyone on that network can still reach `vmdir`. Restrict the directory ports at the upstream firewall; the appliance firewall filters by source `IP`, not by port.
* The `Back-in-Time` trap. `Broadcom` warns that `8.0 U3m` and `9.0.2.0200` block upgrades to `VCF 9.1.1` until `9.1.2` — check the `VMSA-2026-0009 FAQ` and the interoperability matrix if you are mid-upgrade. The patch is still the fix, just read the `FAQ` first.

## `Sources`

* `Broadcom`, `VMSA-2026-0009` (`2026-11-19`, primary source for the `CVE-2026-123890` fixed versions and the `9.8` rating)
* `Broadcom`, `VMSA-2026-0011` (`2026-11-24`, updated `2026-12-02`, primary source for `CVE-2026-123903`: `9.1.2` / `9.0.2.0300` / `8.0 U3m` / `VCF 5.2.5`, no workaround, `7.0` extended support only)
* `Broadcom`, `KB 326316` — `VMware vCenter Server versions and build numbers` (primary source for the build numbers)
* `Broadcom`, `VMSA-2026-0009` / `VMSA-2026-0011 Questions and Answers` (`vmware/vcf-security-and-compliance-guidelines` on `GitHub` — the `8.0 U3m` already-covered answer, the `Back-in-Time` restriction, the `VCF 5.x` path)
* `Mandiant` / `Google Threat Intelligence Group`, `ARMORY CASTLE Exploits vSphere` (`2026-11-19` — zero-day exploitation since early `September 2026`, `BONESAW`, the `SRP` session-key disclosure on port `2012`, `data.mdb` and `SAML` key theft)
* `CISA KEV` — `CVE-2026-123890` added `2026-11-20` due `2026-11-23`; `CVE-2026-123903` added `2026-12-15` due `2026-12-18`, forensic triage required
* `Hive Pro` (via `The Hacker News` / `BleepingComputer`, `December 2026` — the `CVE-2026-123903` in-the-wild case: `svcmon` rogue admin, directory dump, `STS` key theft)
* `Ostorlab`, `Rapid7`, `Censys` (corroboration of the advisories, the fixed tables and the exploitation)

Where sources disagree, this scanner follows the vendor advisory and says so. Two live disagreements: the `7.0` line for `CVE-2026-123890` (the `CVE` record does not list `7.0`, but `Broadcom`'s matrix and `FAQ` list it as impacted with no fixed version, and `Mandiant` confirms `BONESAW` works against `7.x` — `Broadcom` wins); and the `9.1.2` / `9.0.2.0300` release notes, which do not name `CVE-2026-123903` — the `VMSA-2026-0011` response matrix does, patches are cumulative, and the matrix wins.

## `Related work`

A `nuclei` template for `CVE-2026-123903` exists upstream (`projectdiscovery/nuclei-templates`, checked `2026-12-18`) and it is a live check: it sends `LDAP SASL/SRP` bind traffic to port `389` and reads the directory back. That is a valid detection approach for people who want proof on a box they own; it does not grade builds, so it cannot tell a `November`-patched `9.1.1.0200` fleet from a fixed one without touching every box. This scanner is the other half: detection-only, no bind, no `SRP`, per-`CVE` build grading plus the local `IOC` hunt. No `nuclei` template for `CVE-2026-123890` existed as of `2026-11-21`. Public `PoC`s exist for both `CVE`s on the exploit side; this tool is the defensive counterpart and sends no exploit traffic.

## `Thanks to`

* `Mandiant` and `Google Threat Intelligence Group` — for the report that turned a patch into an incident response
* `Hive Pro` — for documenting the `CVE-2026-123903` exploitation instead of leaving it as a `KEV` line
* `Broadcom` — for the advisories, the `FAQ`s, and the build-number table
* `0x_Akoko` and `projectdiscovery` — for the upstream `nuclei` template this scanner deliberately does not imitate

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `vCenter`, patch it to the `CVE-2026-123903` floor for your line — then hunt, because patching alone does not evict an attacker who already stole your signing keys.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
