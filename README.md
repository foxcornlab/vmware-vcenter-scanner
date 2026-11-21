# `vmware-vcenter-scanner`

Detection-only triage for `CVE-2026-123890`, the unauthenticated authentication bypass in the `VMware Directory Service` (`vmdir`) inside `VMware vCenter Server` that `Broadcom` patched on `2026-11-19` in `VMSA-2026-0009` — and that `Mandiant` and `Google Threat Intelligence Group` reported the same day had been exploited as a zero-day since early `September 2026` by `ARMORY CASTLE` (formerly `UNC5221`). Grades your `vCenter` version against the fixed builds, fingerprints a live install, and hunts the published compromise signs in your logs. Nothing here sends `SRP` traffic, touches the `DCE/RPC` interface on port `2012`, or logs in.

## `What it checks`

* `CVE-2026-123890` — authentication bypass using an alternate path or channel in the `VMware Directory Service`. An attacker with network access to `vCenter` abuses the `SRP-6a` authentication over `DCE/RPC` on `TCP 2012`, discloses the shared session key, and gets an authenticated session as `administrator@vsphere.local` without knowing any password. From there the attacker runs commands and pulls files through the `vmdirdbcp` `RPC` interface, including the directory database (`data.mdb`) and the `STS SAML` signing keys — which is how the `Golden SAML` follow-on works. `CVSS 3.1 9.8` (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), `CWE-288`. `CISA` added it to `KEV` on `2026-11-20`, due `2026-11-23`.
* `VMSA-2026-0009` also fixes four companion flaws — `CVE-2026-123891` through `CVE-2026-123893` in `SDDC Manager` and `CVE-2026-123894` in `VMware Tools for Windows` (fixed in `Tools 13.1.5` / `12.5.5`) — but this scanner is about the `vCenter` one, the `9.8` that was already being exploited.

Fixed versions, per the `Broadcom` advisory and `KB 326316` (the versions-and-build-numbers table, primary sources):

| `Build` | `Upgrade to` |
| --- | --- |
| `vCenter 9.1.x` | `9.1.1.0200` (build `25901347`) |
| `vCenter 9.0.x` | `9.0.2.0200` (build `25901331`) |
| `vCenter 8.0` | `8.0 U3m` / `8.0.3.01200` (build `25934264`) |
| `VCF 5.x` | `5.2.5` (`vCenter 8.0 U3m` via async patching, `KB 88287`) |
| `vCenter 7.0` | no public patch — contact `Broadcom Support` (extended support only) |
| `vCenter 6.5` / `6.7` | presume affected (`Broadcom FAQ`) |
| `ESXi` hosts | not affected, no update needed (`Broadcom FAQ`) |

There is no workaround. Patching is the only fix.

## `Usage`

```bash
# grade a version string (KB form, API form, or release name)
python3 vcenter_scanner.py --version "8.0.3.0" --build 25600417
python3 vcenter_scanner.py --version "9.1.1.0200"
python3 vcenter_scanner.py --version "8.0 U3m"

# a live vCenter: one read-only RetrieveServiceContent call to /sdk,
# plus a bare TCP connect to port 2012 (sends nothing)
python3 vcenter_scanner.py --url https://vcenter.example.com

# on the vCenter box itself (version from vpxd.log + IOC hunt)
python3 vcenter_scanner.py --local /var/log/vmware
python3 vcenter_scanner.py --local /tmp/vpxd.log

# a whole fleet at once
python3 vcenter_scanner.py --inventory-json fleet.json

# machine output / the fixed-version table
python3 vcenter_scanner.py --version "8.0.3.0" --build 25600417 --json
python3 vcenter_scanner.py --list
```

`--url` `POST`s one `RetrieveServiceContent` `SOAP` call to `/sdk` — the same read-only service description every `vSphere` client asks for first — and reads `apiType`, `version` and `build` out of the `AboutInfo` it returns. No credentials, no session, no `SRP`, no `DCE/RPC`. It also does a bare `TCP` connect to port `2012` to say whether the vulnerable service is reachable from your network position; the connect sends no bytes. `--local` reads the version and build out of the `vpxd.log` startup banner and greps your logs for the compromise signs `Mandiant` published (`BONESAW`, `SLIMSAVAGE`, `CAGEMATCH`, `SAWSNAKE`, `BEARBONES`, `LAZYBONES`, `ActiveSer.jsp`, `/tmp/123`, `sps-*@vsphere.local` accounts, the `33992` listener), and looks for the webshell files on disk. `--inventory-json` takes a list of `{"host": "vc-1", "version": "8.0.3.0", "build": 25600417}` or `{"host": "vc-1", "url": "https://..."}` objects.

Exit codes: `0` patched / not applicable / no IOCs, `1` vulnerable or compromise signs found, `2` unknown, `3` usage error.

`vCenter` ships self-signed certificates by default, so the probe skips `TLS` verification the way every `vSphere` client in a lab does. It never sends credentials over that channel — it never sends any.

## `Traps`

* The build-number trap. The `API` reports version `8.0.3.0` for every patch from `U3` to `U3m` — the version string alone cannot tell `U3k` from `U3m`. Only the build number decides. If you grade without a build, this scanner says `UNKNOWN` and tells you to check `VAMI` or `vpxd.log`, it does not guess `FIXED`.
* The cross-line build trap. Build numbers do not compare across minor lines: `8.0 U2f` (build `25624321`) outranks `8.0 U3k` (build `25600417`) and is still vulnerable, because no fix ships on the `8.0.2` line at all. This scanner grades build against the fixed build of the same line only.
* The `7.0` trap. `vCenter 7.0` is confirmed affected and there is no public patch — `Mandiant` says `BONESAW` works against `7.x` and `8.x` alike. The only path is an extended-support build from `Broadcom Support`, or an upgrade. `6.5` / `6.7` are presumed affected the same way.
* The patch-is-not-enough trap. Patching closes the hole, it does not undo a break-in. `Mandiant` is explicit: the attackers stole the `STS` signing keys, and stolen keys stay valid after the upgrade — that is what lets the `Golden SAML` follow-on forge tokens and bypass `MFA`. Patch, then rotate the `STS` keys, hunt for the new `sps-*@vsphere.local` admin accounts and the `33992` listener, and check the `ESXi` hosts for unknown `SSH` keys. `--local` checks the published signs for you, and no hits in the logs checked is not a clean bill.
* The `ESXi` trap. `ESXi` hosts are not affected and need no update — the flaw is in the `vCenter Directory Service`, not the hypervisor. The scanner says `NOT_APPLICABLE` for `HostAgent` so you do not burn a maintenance window on the wrong box.
* The `2012`-quiet trap. A vulnerable version grades `VULNERABLE` even when `TCP 2012` is not reachable from where you ran the scan. Reachability from your desk is not reachability from the management network — anyone on that network can still reach `vmdir`.
* The `Back-in-Time` trap. `Broadcom` warns that `8.0 U3m` and `9.0.2.0200` block upgrades to `VCF 9.1.1` until `9.1.2` — check the `VMSA-2026-0009 FAQ` and the interoperability matrix if you are mid-upgrade. The patch is still the fix, just read the `FAQ` first.

## `Sources`

* `Broadcom`, `VMSA-2026-0009` (`2026-11-19`, primary source for the fixed versions and the `9.8` rating)
* `Broadcom`, `KB 326316` — `VMware vCenter Server versions and build numbers` (primary source for the build numbers: `9.1.1.0200` / `25901347`, `9.0.2.0200` / `25901331`, `8.0 U3m` / `25934264`)
* `Broadcom`, `VMSA-2026-0009 Questions and Answers` (`vmware/vcf-security-and-compliance-guidelines` on `GitHub` — the `Back-in-Time` restriction, the `VCF 5.x` path, the older-version guidance)
* `Mandiant` / `Google Threat Intelligence Group`, `ARMORY CASTLE Exploits vSphere` (`2026-11-19` — zero-day exploitation since early `September 2026`, `BONESAW`, the `SRP` session-key disclosure on port `2012`, `data.mdb` and `SAML` key theft)
* `CISA KEV`, `2026-11-20` (added, due `2026-11-23`)
* `BleepingComputer`, `Rapid7`, `Censys`, `NetworkWorld` (`2026-11-19`/`20`, corroboration of the advisory, the fixed table and the exploitation)

Where sources disagree, this scanner follows the vendor advisory and says so. The one live disagreement is the `7.0` line: the `CVE` record does not list `7.0`, but `Broadcom`'s matrix and `FAQ` list it as impacted with no fixed version, and `Mandiant` confirms `BONESAW` works against `7.x`. `Broadcom` wins.

## `Related work`

No `nuclei` template for `CVE-2026-123890` existed as of `2026-11-21`, and no public detection scanner ships the fixed-build table — an `exploit-intel` shell script does the same `/sdk` read but needs the operator to supply the fixed builds, otherwise it answers `UNKNOWN`. That gap is why this scanner exists: the table is built in, the local `IOC` hunt is built in, and the grading is tested. A public `PoC` (`LLCForge/CVE-2026-123890`) exists for the exploit side; this tool is the defensive counterpart and sends no exploit traffic.

## `Thanks to`

* `Mandiant` and `Google Threat Intelligence Group` — for the report that turned a patch into an incident response
* `Broadcom` — for the advisory, the `FAQ`, and the build-number table

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `vCenter`, patch it — then hunt, because patching alone does not evict an attacker who already stole your signing keys.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
