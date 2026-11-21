#!/usr/bin/env python3
"""Detection-only triage for VMware vCenter CVE-2026-123890.

Unauthenticated authentication bypass in the VMware Directory Service
(`vmdir`). An attacker with network access to a vCenter Server can
abuse the SRP-6a authentication over DCE/RPC on TCP port 2012, disclose
the shared session key, and walk away with an authenticated session as
`administrator@vsphere.local` — no password needed. From there the
attacker runs commands through the `vmdirdbcp` RPC interface and pulls
files, including the directory database (`data.mdb`) and the STS SAML
signing keys, which is how the Golden SAML follow-on works.
CVSS 3.1 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H), CWE-288.
Broadcom patched it 2026-11-19 in VMSA-2026-0009. Mandiant and Google
Threat Intelligence Group reported the same day that ARMORY CASTLE
(formerly UNC5221) had been exploiting it as a zero-day since early
September 2026. CISA added it to KEV on 2026-11-20, due 2026-11-23.

Detection only. This scanner never touches the vulnerable RPC
interface, never sends SRP traffic, and never logs in. The only thing
it asks a remote vCenter for is the same `RetrieveServiceContent` call
any vSphere client makes to learn the product version and build — a
read-only service description, no credentials, no session. Everything
else is version-table grading against Broadcom's own build numbers,
plus reading logs your box already wrote.

Fixed releases, per Broadcom VMSA-2026-0009 and KB 326316 (the
versions-and-build-numbers table, primary sources):

    vCenter 9.1.x  -> 9.1.1.0200  (build 25901347)
    vCenter 9.0.x  -> 9.0.2.0200  (build 25901331)
    vCenter 8.0    -> 8.0 U3m     (8.0.3.01200, build 25934264)
    VCF 5.x        -> 5.2.5 (vCenter 8.0 U3m via async patching, KB 88287)
    vCenter 7.0    -> no public patch; Broadcom Support, extended support only
    vCenter 6.5/6.7 -> presume affected, per the Broadcom FAQ

There is no workaround. Patching is the only fix, and patching alone
is not enough if the box was already hit: stolen STS signing keys
stay valid after the upgrade, so rotate them and hunt for the
compromise signs (`--local` checks the ones Mandiant published).
"""

import argparse
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "1.0.0"

CVE_MAIN = "CVE-2026-123890"
CVSS = "9.8"
CWE = "CWE-288"
ADVISORY = "VMSA-2026-0009"
KEV_DUE = "2026-11-23"

EXIT_CLEAN = 0
EXIT_VULNERABLE = 1
EXIT_UNKNOWN = 2
EXIT_USAGE = 3

# (line key, fixed version tuple, fixed build) — Broadcom KB 326316.
# The version tuple is the KB form: 8.0.3.01200 -> (8, 0, 3, 1200).
# The API (`RetrieveServiceContent`) reports version "8.0.3.0" and the
# build separately, so the build is what actually decides the grade.
FIXED = {
    (9, 1): ((9, 1, 1, 200), 25901347, "9.1.1.0200"),
    (9, 0): ((9, 0, 2, 200), 25901331, "9.0.2.0200"),
    (8, 0, 3): ((8, 0, 3, 1200), 25934264, "8.0 U3m (8.0.3.01200)"),
}

# Release-name aliases people actually type, -> KB version tuple.
RELEASE_ALIASES = {
    "8.0 u3m": (8, 0, 3, 1200),
    "8.0 u3k": (8, 0, 3, 1000),
    "8.0 u3j": (8, 0, 3, 900),
    "8.0 u3i": (8, 0, 3, 800),
    "8.0 u3h": (8, 0, 3, 700),
    "8.0 u3g": (8, 0, 3, 600),
    "8.0 u3e": (8, 0, 3, 500),
    "8.0 u3d": (8, 0, 3, 400),
    "8.0 u3c": (8, 0, 3, 300),
    "8.0 u3b": (8, 0, 3, 200),
    "8.0 u3a": (8, 0, 3, 100),
    "8.0 u3": (8, 0, 3, 0),
    "8.0 u2f": (8, 0, 2, 600),
    "8.0 u2e": (8, 0, 2, 500),
    "8.0 u2d": (8, 0, 2, 400),
    "8.0 u2c": (8, 0, 2, 300),
    "8.0 u2b": (8, 0, 2, 200),
    "8.0 u2a": (8, 0, 2, 100),
    "8.0 u2": (8, 0, 2, 0),
    "8.0 u1e": (8, 0, 1, 500),
    "8.0 u1d": (8, 0, 1, 400),
    "8.0 u1c": (8, 0, 1, 300),
    "8.0 u1b": (8, 0, 1, 200),
    "8.0 u1a": (8, 0, 1, 100),
    "8.0 u1": (8, 0, 1, 0),
}

SDK_PATH = "/sdk"
VMDIR_PORT = 2012
# The port Mandiant's reporting and the Zambia CSA advisory flag as a
# compromise sign (an unexpected listener). Checking /proc/net/tcp for
# it is a local read, not a probe.
SUSPECT_LISTEN_PORT = 33992

# A plain service-description call. No credentials, no session, no SRP,
# no DCE/RPC — this is what every vSphere client asks first.
RETRIEVE_SERVICE_CONTENT = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
    ' xmlns:vim25="urn:vim25">'
    "<soapenv:Body>"
    "<vim25:RetrieveServiceContent>"
    '<vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this>'
    "</vim25:RetrieveServiceContent>"
    "</soapenv:Body>"
    "</soapenv:Envelope>"
)

# vpxd.log startup banner: "Log for VMware VirtualCenter, version
# 8.0.3.0 build-25934264". Also accept the version= / build= form.
VPXD_BANNER = re.compile(
    r"version[= ]\s*(\d+(?:\.\d+){1,3})[^0-9]*?build[-= ]\s*(\d+)",
    re.IGNORECASE,
)

# Compromise signs published by Mandiant/GTIG (BONESAW, SLIMSAVAGE,
# CAGEMATCH, SAWSNAKE, BEARBONES, LAZYBONES) and the follow-on
# advisories (sps-* SSO admin accounts, the 33992 listener).
IOC_PATTERNS = (
    ("BONESAW tool", re.compile(r"bonesaw", re.IGNORECASE)),
    ("SLIMSAVAGE webshell", re.compile(r"slimsavage", re.IGNORECASE)),
    ("CAGEMATCH webshell", re.compile(r"cagematch", re.IGNORECASE)),
    ("SAWSNAKE (Golden SAML)", re.compile(r"sawsnake", re.IGNORECASE)),
    ("BEARBONES backdoor", re.compile(r"bearbones", re.IGNORECASE)),
    ("LAZYBONES backdoor", re.compile(r"lazybones", re.IGNORECASE)),
    ("SLIMSAVAGE webshell file", re.compile(r"ActiveSer\.jsp")),
    ("BONESAW drop path", re.compile(r"/tmp/123\b")),
    ("suspect listener port", re.compile(r"\b33992\b")),
    ("unexpected SSO admin account",
     re.compile(r"sps-[A-Za-z0-9_-]+@vsphere\.local")),
)

# Webshell filenames hunted on disk under --local.
WEBSHELL_NAMES = ("ActiveSer.jsp", "u.jsp")

MAX_LOG_BYTES = 50 * 1024 * 1024  # per file, so a giant log cannot OOM us


def ver_tuple(text):
    """Parse "8.0.3.01200" into (8, 0, 3, 1200). None if unparseable."""
    parts = text.strip().split(".")
    if not 2 <= len(parts) <= 4:
        return None
    try:
        nums = tuple(int(p) for p in parts)
    except ValueError:
        return None
    return nums + (0,) * (4 - len(nums))


def fmt_version(version):
    """Render a version tuple, keeping KB patch levels zero-padded."""
    if version[3] > 0:
        return "%d.%d.%d.%04d" % version
    return "%d.%d.%d.%d" % version


def parse_version(raw):
    """Split a version string into a 4-tuple. Handles release names."""
    s = raw.strip()
    alias = RELEASE_ALIASES.get(s.lower())
    if alias is not None:
        return alias
    s = re.sub(r"^vcenter( server)?[/\s-]+", "", s, flags=re.IGNORECASE)
    s = re.sub(r"^v", "", s)
    token = s.split()[0] if s.split() else ""
    return ver_tuple(token)


def fixed_for(version):
    """Return (fixed version tuple, fixed build, fixed label) for a line.

    None when the line has no fix in the advisory table at all.
    """
    if version[:2] in ((9, 1), (9, 0)):
        return FIXED[version[:2]]
    if version[:3] == (8, 0, 3):
        return FIXED[(8, 0, 3)]
    return None


def grade(version, build=None):
    """Grade a parsed version tuple plus optional build number.

    Returns (verdict, detail) with verdict VULNERABLE, FIXED,
    NOT_APPLICABLE or UNKNOWN. Build numbers only compare inside one
    release line — 8.0 U2f (build 25624321) outranks 8.0 U3k (25600417)
    and is still vulnerable, so cross-line build comparison is a trap.
    """
    if version is None:
        return "UNKNOWN", "no parseable version"

    major = version[0]
    if major <= 6:
        return "VULNERABLE", (
            "vCenter 6.x and older: presume affected per the Broadcom "
            "FAQ; no patch is listed, upgrade to a supported release"
        )
    if major == 7:
        return "VULNERABLE", (
            "vCenter 7.0: confirmed affected, no public patch — contact "
            "Broadcom Support if you hold an extended support contract"
        )
    if version[:2] == (8, 0) and version[2] in (0, 1, 2):
        return "VULNERABLE", (
            "vCenter 8.0 Update %d: no fix ships on the 8.0.%d line, "
            "upgrade to 8.0 U3m (8.0.3.01200, build 25934264)"
            % (version[2], version[2])
        )

    fixed = fixed_for(version)
    if fixed is None:
        return "UNKNOWN", (
            "version %s is newer than the VMSA-2026-0009 table — check "
            "it against the advisory, this scanner does not guess about "
            "releases it has not seen" % fmt_version(version)
        )
    fixed_ver, fixed_build, fixed_label = fixed

    if build is not None:
        if build >= fixed_build:
            return "FIXED", (
                "build %d is at or above the fixed build %d (%s)"
                % (build, fixed_build, fixed_label)
            )
        return "VULNERABLE", (
            "build %d is below the fixed build %d (%s); upgrade"
            % (build, fixed_build, fixed_label)
        )

    if version[3] > 0:
        # KB-style patch level present, e.g. 9.1.1.0200.
        if version >= fixed_ver:
            return "FIXED", (
                "version %s is at or above the fixed release %s"
                % (fmt_version(version), fixed_label)
            )
        return "VULNERABLE", (
            "version %s is below the fixed release %s; upgrade"
            % (fmt_version(version), fixed_label)
        )

    # API-style version (8.0.3.0) with no build: the patch level is
    # invisible. If the line's fixed release shares the same first
    # three components, only the build can decide.
    if version[:3] == fixed_ver[:3]:
        return "UNKNOWN", (
            "version %s hides the patch level — 8.0.3.0 could be any "
            "patch from U3 to U3m; the build number decides, check VAMI "
            "or vpxd.log" % fmt_version(version)
        )
    if version[:3] > fixed_ver[:3]:
        return "FIXED", (
            "version %s is above the fixed release %s"
            % (fmt_version(version), fixed_label)
        )
    return "VULNERABLE", (
        "version %s is below the fixed release %s; upgrade"
        % (fmt_version(version), fixed_label)
    )


def _unverified_context():
    """vCenter ships self-signed certificates by default; the probe
    only reads public version info, so verification is skipped the way
    every vSphere client in a lab does it. Never send credentials over
    this channel — this tool never sends any."""
    ctx = ssl._create_unverified_context()
    return ctx


def fetch(url, data=None, timeout=10):
    """GET (or POST when data is given). Returns (status, headers, text).

    Status None means the connection itself failed; the detail string
    says why. HTTPS uses an unverified context (see above).
    """
    headers = {"User-Agent": "vcenter-scanner/1.0 (detection-only triage)"}
    if data is not None:
        headers["Content-Type"] = "text/xml"
        headers["SOAPAction"] = "urn:vim25/8.0"
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(
            request, timeout=timeout, context=_unverified_context()
        ) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, dict(resp.headers), body, None
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return exc.code, dict(exc.headers or {}), body, None
    except Exception as exc:  # connection refused, DNS, timeout, TLS
        return None, {}, "", str(exc)


def _tag(body, name):
    """Pull <name>...</name> out of a SOAP body. None if absent."""
    match = re.search(r"<%s>([^<]+)</%s>" % (name, name), body)
    return match.group(1).strip() if match else None


def parse_service_content(body):
    """Parse AboutInfo out of a RetrieveServiceContent response.

    Returns (api_type, full_name, version, build) with version/build as
    strings, or None when the body carries no AboutInfo at all.
    """
    if not body or "<about>" not in body.lower():
        return None
    version = _tag(body, "version")
    build = _tag(body, "build")
    if version is None and build is None:
        return None
    return (
        _tag(body, "apiType"),
        _tag(body, "fullName"),
        version,
        build,
    )


def check_port_2012(host, timeout=3):
    """Bare TCP connect to the vmdir RPC port. Sends nothing.

    Open means the vulnerable service is reachable from this network
    position; closed means it is filtered or the box is down. This is
    a connect check, not an RPC call — no DCE/RPC bytes are sent.
    """
    try:
        sock = socket.create_connection((host, VMDIR_PORT), timeout=timeout)
        sock.close()
        return True, "TCP %d reachable from here (vmdird listens here)" % VMDIR_PORT
    except Exception as exc:
        return False, "TCP %d not reachable (%s)" % (VMDIR_PORT, exc)


def probe_url(base):
    """Fingerprint a live vCenter and grade it.

    One POST of RetrieveServiceContent to /sdk, plus a bare TCP
    connect to port 2012. Never sends SRP, DCE/RPC or credentials.
    Returns a result dict.
    """
    result = {
        "target": base,
        "is_vcenter": False,
        "api_type": None,
        "full_name": None,
        "version": None,
        "build": None,
        "version_source": None,
        "vmdir_2012": None,
        "vmdir_2012_detail": None,
        "verdict": "UNKNOWN",
        "detail": "",
    }

    parsed = urllib.parse.urlparse(base)
    host = parsed.hostname or base
    if not parsed.scheme:
        base = "https://" + base
        parsed = urllib.parse.urlparse(base)
        host = parsed.hostname or base

    url = base.rstrip("/") + SDK_PATH
    status, _headers, body, error = fetch(
        url, data=RETRIEVE_SERVICE_CONTENT.encode("utf-8")
    )
    if status is None:
        result["detail"] = "vCenter unreachable at %s (%s)" % (url, error)
        return result
    if status == 404:
        result["verdict"] = "NOT_VCENTER"
        result["detail"] = "/sdk returned 404 — nothing vSphere-shaped here"
        return result

    about = parse_service_content(body)
    if about is None:
        result["verdict"] = "UNKNOWN"
        result["detail"] = (
            "/sdk answered HTTP %s but returned no AboutInfo — the "
            "endpoint may be proxied or the response filtered; check "
            "the version on the box" % status
        )
        return result

    api_type, full_name, version, build = about
    result["api_type"] = api_type
    result["full_name"] = full_name
    result["version"] = version
    result["build"] = build
    result["version_source"] = "/sdk RetrieveServiceContent"

    if api_type == "HostAgent":
        result["verdict"] = "NOT_APPLICABLE"
        result["detail"] = (
            "this is an ESXi host (%s), not vCenter — ESXi is not "
            "affected by CVE-2026-123890 and needs no update, per the "
            "Broadcom FAQ" % (full_name or version or "unknown build")
        )
        return result
    if api_type not in (None, "VirtualCenter"):
        result["verdict"] = "UNKNOWN"
        result["detail"] = (
            "unrecognised apiType %r — not a vCenter this scanner knows "
            "how to grade" % api_type
        )
        return result

    result["is_vcenter"] = True
    open_2012, detail_2012 = check_port_2012(host)
    result["vmdir_2012"] = open_2012
    result["vmdir_2012_detail"] = detail_2012

    parsed_version = parse_version(version) if version else None
    build_int = None
    if build:
        try:
            build_int = int(build)
        except ValueError:
            build_int = None
    verdict, why = grade(parsed_version, build_int)
    result["verdict"] = verdict
    result["detail"] = why
    if verdict == "VULNERABLE" and not open_2012:
        result["detail"] += (
            "; TCP 2012 is not reachable from here, which limits "
            "exposure from this network position — it does not fix the "
            "box, anyone on its management network can still reach it"
        )
    if verdict == "FIXED" and build is None:
        result["detail"] += (
            "; graded on the version string alone, confirm the build "
            "in VAMI if you want the belt-and-braces check"
        )
    return result


def extract_vpxd_version(text):
    """Pull (version tuple, build int) out of vpxd.log text."""
    match = VPXD_BANNER.search(text)
    if not match:
        return None, None
    return ver_tuple(match.group(1)), int(match.group(2))


def _read_text_capped(path):
    """Read a log file as text, capped so a huge log cannot OOM us."""
    try:
        size = path.stat().st_size
    except OSError:
        return ""
    try:
        with open(path, "rb") as handle:
            data = handle.read(min(size, MAX_LOG_BYTES))
        return data.decode("utf-8", errors="replace")
    except OSError:
        return ""


def hunt_iocs(paths):
    """Grep log files for published compromise signs.

    Returns a list of {kind, file, line} hits. No hits is not a clean
    bill — it only means these strings were not in the logs checked.
    """
    hits = []
    for path in paths:
        text = _read_text_capped(path)
        if not text:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for kind, pattern in IOC_PATTERNS:
                if pattern.search(line):
                    hits.append({
                        "kind": kind,
                        "file": str(path),
                        "line": lineno,
                        "sample": line.strip()[:200],
                    })
                    break  # one hit per line is enough
    return hits


def hunt_webshells(root):
    """Look for the published webshell filenames under a directory."""
    found = []
    for name in WEBSHELL_NAMES:
        for path in root.rglob(name):
            if path.is_file():
                found.append(str(path))
    return found


def check_suspect_listener(proc_net="/proc/net/tcp"):
    """True when something is LISTENing on the suspect port 33992.

    Reads /proc/net/tcp (and tcp6) directly — a local read, no tools.
    Returns None when /proc is not available (e.g. a copied log bundle
    on another OS).
    """
    port_hex = "%04X" % SUSPECT_LISTEN_PORT
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4:
                continue
            local = fields[1]
            state = fields[3]
            if local.rsplit(":", 1)[-1] == port_hex and state == "0A":
                return True
    if not Path("/proc/net/tcp").exists():
        return None
    return False


def find_logs(root):
    """Collect the log files worth reading under a directory."""
    logs = []
    if root.is_file():
        return [root]
    for name in ("vpxd/vpxd.log", "vpxd.log", "vmdird/vmdird.log",
                 "vmdird.log"):
        candidate = root / name
        if candidate.is_file():
            logs.append(candidate)
    # Anything else ending .log directly under the tree, capped.
    for path in root.rglob("*.log"):
        if path.is_file() and path not in logs:
            logs.append(path)
    return logs[:50]


def read_local(path):
    """Grade a vCenter on disk: vpxd.log version + IOC hunt.

    `path` is a vpxd.log file or a log directory (e.g. /var/log/vmware
    on the appliance, or a copied bundle). Returns a result dict.
    """
    result = {
        "target": str(path),
        "is_vcenter": False,
        "version": None,
        "build": None,
        "version_source": None,
        "verdict": "UNKNOWN",
        "detail": "",
        "ioc_hits": [],
        "webshell_files": [],
        "suspect_listener_33992": None,
    }
    target = Path(path)
    if not target.exists():
        result["detail"] = "path does not exist: %s" % path
        return result

    logs = find_logs(target)
    if not logs:
        result["detail"] = (
            "no vpxd.log or vmdird.log found under %s — point --local "
            "at the vpxd.log file or at /var/log/vmware" % path
        )
        return result

    version = None
    build = None
    version_source = None
    # vpxd logs first (the banner lives there), then any other log —
    # a bare vpxd.log passed directly has no "vpxd" in its temp name.
    ordered = sorted(logs, key=lambda log: 0 if "vpxd" in log.name else 1)
    for log in ordered:
        text = _read_text_capped(log)
        version, build = extract_vpxd_version(text)
        if version is not None:
            version_source = str(log)
            break
    if version is not None:
        result["is_vcenter"] = True
        result["version"] = fmt_version(version)
        result["build"] = str(build) if build is not None else None
        result["version_source"] = version_source

    result["ioc_hits"] = hunt_iocs(logs)
    root = target if target.is_dir() else target.parent
    result["webshell_files"] = hunt_webshells(root)
    result["suspect_listener_33992"] = check_suspect_listener()

    if version is None:
        result["detail"] = (
            "logs found but no vpxd startup banner with a version — "
            "the install may log elsewhere, check VAMI"
        )
    else:
        verdict, why = grade(version, build)
        result["verdict"] = verdict
        result["detail"] = why

    if result["ioc_hits"] or result["webshell_files"]:
        result["verdict"] = "VULNERABLE"
        result["detail"] += (
            "; COMPROMISE SIGNS FOUND in the logs/files checked — treat "
            "the box as breached, not just unpatched, and work the "
            "incident response path (rotate STS keys, check ESXi hosts)"
        )
    elif result["suspect_listener_33992"]:
        result["verdict"] = "VULNERABLE"
        result["detail"] += (
            "; something is LISTENing on TCP 33992, the port Mandiant's "
            "reporting flags as a compromise sign — investigate before "
            "you trust the patch state"
        )
    return result


def verdict_exit(verdict):
    """Map a verdict to this tool's exit code."""
    if verdict == "VULNERABLE":
        return EXIT_VULNERABLE
    if verdict == "UNKNOWN":
        return EXIT_UNKNOWN
    return EXIT_CLEAN


def summarise(results):
    """One-line human summary plus the worst exit code."""
    counts = {}
    for item in results:
        counts[item["verdict"]] = counts.get(item["verdict"], 0) + 1
    worst = EXIT_CLEAN
    for item in results:
        worst = max(worst, verdict_exit(item["verdict"]))
    parts = ["%s: %d" % (key, counts[key]) for key in sorted(counts)]
    return ", ".join(parts), worst


def print_result(result, as_json=False):
    """Render one result for a human, or as JSON."""
    if as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print("target: %s" % result["target"])
    if result.get("api_type"):
        print("api type: %s" % result["api_type"])
    if result.get("full_name"):
        print("product: %s" % result["full_name"])
    if result.get("version"):
        source = result.get("version_source") or "given"
        build = result.get("build")
        print("version: %s%s (from %s)" % (
            result["version"],
            (" build %s" % build) if build else "",
            source,
        ))
    if result.get("vmdir_2012") is not None:
        print("vmdir TCP 2012: %s — %s" % (
            "reachable" if result["vmdir_2012"] else "not reachable",
            result["vmdir_2012_detail"],
        ))
    if result.get("ioc_hits") is not None:
        if result["ioc_hits"]:
            print("IOC hits: %d" % len(result["ioc_hits"]))
            for hit in result["ioc_hits"]:
                print("  [%s] %s:%s: %s" % (
                    hit["kind"], hit["file"], hit["line"], hit["sample"]))
        else:
            print("IOC hits: none in the logs checked "
                  "(no hits is not a clean bill)")
    if result.get("webshell_files") is not None:
        if result["webshell_files"]:
            print("webshell files found:")
            for found in result["webshell_files"]:
                print("  %s" % found)
    if result.get("suspect_listener_33992") is not None:
        print("listener on TCP 33992: %s" % (
            "YES — investigate"
            if result["suspect_listener_33992"] else "no"))
    print("verdict: %s" % result["verdict"])
    print(result["detail"])


def fixed_table():
    """The advisory table, for --list."""
    return {
        "cve": CVE_MAIN,
        "cvss": CVSS,
        "cwe": CWE,
        "advisory": ADVISORY,
        "cisa_kev_due": KEV_DUE,
        "exploited": "yes, as a zero-day since early September 2026 "
                     "(Mandiant/GTIG, ARMORY CASTLE)",
        "fixed": {
            "vCenter 9.1.x": "9.1.1.0200 (build 25901347)",
            "vCenter 9.0.x": "9.0.2.0200 (build 25901331)",
            "vCenter 8.0": "8.0 U3m / 8.0.3.01200 (build 25934264)",
            "VCF 5.x": "5.2.5 (vCenter 8.0 U3m via async patching, KB 88287)",
        },
        "no_public_patch": {
            "vCenter 7.0": "contact Broadcom Support (extended support)",
            "vCenter 6.5/6.7": "presume affected (Broadcom FAQ)",
        },
        "workaround": "none — patching is the only fix",
        "probe": "POST RetrieveServiceContent to /sdk (unauthenticated, "
                 "read-only) + bare TCP connect to port 2012",
    }


def main(argv=None):
    """Parse args, run one mode, exit 0/1/2/3."""
    parser = argparse.ArgumentParser(
        description="Detection-only triage for VMware vCenter %s "
        "(unauthenticated vmdir auth bypass, CVSS 9.8). "
        "No payloads, no SRP, no exploit traffic." % CVE_MAIN
    )
    parser.add_argument("--version", metavar="VERSION",
                        help='grade a version string, e.g. "8.0.3.0" '
                        'or "9.1.1.0200" or "8.0 U3m"')
    parser.add_argument("--build", metavar="BUILD", type=int,
                        help="build number to grade with --version, "
                        "e.g. 25934264")
    parser.add_argument("--url", metavar="URL",
                        help="probe a live vCenter, e.g. "
                        "https://vcenter.example.com")
    parser.add_argument("--local", metavar="PATH",
                        help="grade a vCenter on disk: vpxd.log file or "
                        "log directory (e.g. /var/log/vmware), with an "
                        "IOC hunt through the logs")
    parser.add_argument("--inventory-json", metavar="FILE",
                        help="grade a fleet: JSON list of {\"host\", "
                        "\"version\", \"build\"} and/or {\"host\", \"url\"} "
                        "objects")
    parser.add_argument("--list", action="store_true",
                        help="print the fixed-version table and exit")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable output")
    args = parser.parse_args(argv)

    if args.list:
        table = fixed_table()
        if args.json:
            print(json.dumps(table, indent=2, sort_keys=True))
        else:
            for key, value in table.items():
                print("%s: %s" % (key, value))
        return EXIT_CLEAN

    modes = [args.version, args.url, args.local, args.inventory_json]
    if sum(1 for mode in modes if mode) != 1:
        parser.error(
            "exactly one of --version, --url, --local, "
            "--inventory-json is required"
        )

    if args.version:
        parsed = parse_version(args.version)
        verdict, detail = grade(parsed, args.build)
        result = {
            "target": args.version,
            "version": args.version,
            "build": str(args.build) if args.build else None,
            "verdict": verdict,
            "detail": detail,
        }
        print_result(result, as_json=args.json)
        return verdict_exit(verdict)

    if args.url:
        result = probe_url(args.url)
        print_result(result, as_json=args.json)
        return verdict_exit(result["verdict"])

    if args.local:
        result = read_local(args.local)
        print_result(result, as_json=args.json)
        return verdict_exit(result["verdict"])

    # --inventory-json
    try:
        inventory = json.loads(Path(args.inventory_json).read_text())
    except (OSError, ValueError) as exc:
        print("cannot read inventory: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    if not isinstance(inventory, list):
        print("inventory must be a JSON list", file=sys.stderr)
        return EXIT_USAGE

    results = []
    for entry in inventory:
        host = entry.get("host", "?")
        if entry.get("version"):
            parsed = parse_version(entry["version"])
            build = entry.get("build")
            try:
                build = int(build) if build is not None else None
            except (TypeError, ValueError):
                build = None
            verdict, detail = grade(parsed, build)
            results.append({
                "target": host,
                "version": entry["version"],
                "build": str(build) if build else None,
                "verdict": verdict,
                "detail": detail,
            })
        elif entry.get("url"):
            result = probe_url(entry["url"])
            result["target"] = host
            results.append(result)
        else:
            results.append({
                "target": host,
                "verdict": "UNKNOWN",
                "detail": "entry has neither version nor url",
            })

    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        for result in results:
            print_result(result)
            print("---")
        summary, _worst = summarise(results)
        print("summary: %s" % summary)
    _summary, worst = summarise(results)
    return worst


if __name__ == "__main__":
    sys.exit(main())
