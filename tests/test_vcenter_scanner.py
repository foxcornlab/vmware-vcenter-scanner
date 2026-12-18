#!/usr/bin/env python3
"""Tests for vcenter_scanner.py — run with
`python3 -m unittest discover -s tests -v`. No network beyond localhost
mock servers, no real vCenter needed."""

import json
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import vcenter_scanner as vs


def soap_response(api_type="VirtualCenter", version="8.0.3.0",
                  build="25600417",
                  full_name="VMware vCenter Server 8.0.3.0 build-25600417"):
    """A RetrieveServiceContent response shaped like a real vCenter."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
<soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25">
<returnval><about><name>VMware vCenter Server</name>
<fullName>%s</fullName><vendor>VMware, Inc.</vendor>
<version>%s</version><build>%s</build>
<apiType>%s</apiType><apiVersion>8.0.3.0</apiVersion>
</about></returnval></RetrieveServiceContentResponse>
</soapenv:Body></soapenv:Envelope>""" % (
        full_name, version, build, api_type)


def make_handler(response_body=None, status=200):
    """Build a handler serving one SOAP body on POST /sdk."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            # The scanner must never send SRP / DCE-RPC / vmdir traffic.
            lowered = raw.lower()
            assert "retrieveservicecontent" in lowered, \
                "probe is not a RetrieveServiceContent call"
            assert "srp" not in lowered, "probe sent SRP traffic"
            assert "dcerpc" not in lowered, "probe sent DCE/RPC traffic"
            assert "vmdir" not in lowered, "probe touched the directory service"
            assert "administrator" not in lowered, "probe sent credentials"
            assert "password" not in lowered, "probe sent credentials"
            assert "ldap" not in lowered, "probe sent LDAP traffic"
            assert "sasl" not in lowered, "probe sent SASL traffic"
            assert "svcmon" not in lowered, "probe sent credentials"
            if self.path == "/sdk" and response_body is not None:
                data = response_body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/xml")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(404)
                self.end_headers()

        def do_GET(self):
            self.send_response(404)
            self.end_headers()

    return Handler


def serve(handler):
    """Start a mock server on localhost, return (server, base_url)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class TestParseVersion(unittest.TestCase):
    def test_api_style(self):
        self.assertEqual(vs.parse_version("8.0.3.0"), (8, 0, 3, 0))
        self.assertEqual(vs.parse_version("9.0.2.0"), (9, 0, 2, 0))

    def test_kb_style_patch_level(self):
        self.assertEqual(vs.parse_version("8.0.3.01200"), (8, 0, 3, 1200))
        self.assertEqual(vs.parse_version("9.1.1.0200"), (9, 1, 1, 200))
        self.assertEqual(vs.parse_version("9.0.2.0200"), (9, 0, 2, 200))

    def test_release_names(self):
        self.assertEqual(vs.parse_version("8.0 U3m"), (8, 0, 3, 1200))
        self.assertEqual(vs.parse_version("8.0 U3k"), (8, 0, 3, 1000))
        self.assertEqual(vs.parse_version("8.0 U2f"), (8, 0, 2, 600))

    def test_short_versions(self):
        self.assertEqual(vs.parse_version("7.0"), (7, 0, 0, 0))
        self.assertEqual(vs.parse_version("6.7"), (6, 7, 0, 0))

    def test_garbage(self):
        self.assertIsNone(vs.parse_version("not-a-version"))
        self.assertIsNone(vs.parse_version(""))


class TestGrade(unittest.TestCase):
    def test_fixed_by_build_8(self):
        verdict, _ = vs.grade((8, 0, 3, 0), 25934264)
        self.assertEqual(verdict, "FIXED")

    def test_vulnerable_by_build_8(self):
        verdict, _ = vs.grade((8, 0, 3, 0), 25600417)
        self.assertEqual(verdict, "VULNERABLE")

    def test_fixed_by_build_90(self):
        # 25901331 is 9.0.2.0200: closes 123890, open to 123903.
        self.assertEqual(vs.grade((9, 0, 2, 0), 25901331)[0], "VULNERABLE")
        self.assertEqual(vs.grade((9, 0, 2, 0), 25937208)[0], "FIXED")
        self.assertEqual(vs.grade((9, 0, 2, 0), 25629525)[0], "VULNERABLE")

    def test_fixed_by_build_91(self):
        # 25901347 is 9.1.1.0200: closes 123890, open to 123903.
        self.assertEqual(vs.grade((9, 1, 1, 0), 25901347)[0], "VULNERABLE")
        self.assertEqual(vs.grade((9, 1, 2, 0), 25946533)[0], "FIXED")
        self.assertEqual(vs.grade((9, 1, 1, 0), 25712839)[0], "VULNERABLE")
        self.assertEqual(vs.grade((9, 1, 0, 0), 25629530)[0], "VULNERABLE")

    def test_fixed_by_kb_version(self):
        self.assertEqual(vs.grade((9, 1, 1, 200))[0], "VULNERABLE")
        self.assertEqual(vs.grade((9, 0, 2, 200))[0], "VULNERABLE")
        self.assertEqual(vs.grade((9, 0, 2, 300))[0], "FIXED")
        self.assertEqual(vs.grade((9, 1, 2, 0))[0], "FIXED")
        self.assertEqual(vs.grade((8, 0, 3, 1200))[0], "FIXED")
        self.assertEqual(vs.grade((9, 1, 0, 300))[0], "VULNERABLE")
        self.assertEqual(vs.grade((8, 0, 3, 1000))[0], "VULNERABLE")

    def test_api_version_without_build_is_unknown(self):
        # 8.0.3.0 hides the patch level: U3 through U3m all report it.
        self.assertEqual(vs.grade((8, 0, 3, 0))[0], "UNKNOWN")
        self.assertEqual(vs.grade((9, 0, 2, 0))[0], "UNKNOWN")
        # 9.1.1.0 hides 123890's patch level but is plainly below
        # 9.1.2, so 123903 is decidable: VULNERABLE overall.
        self.assertEqual(vs.grade((9, 1, 1, 0))[0], "VULNERABLE")

    def test_api_version_below_fixed_line_is_vulnerable(self):
        self.assertEqual(vs.grade((9, 1, 0, 0))[0], "VULNERABLE")
        self.assertEqual(vs.grade((9, 0, 1, 0))[0], "VULNERABLE")
        self.assertEqual(vs.grade((8, 0, 2, 0))[0], "VULNERABLE")

    def test_cross_line_build_trap(self):
        # 8.0 U2f build 25624321 outranks 8.0 U3k build 25600417 and is
        # still vulnerable: builds never compare across minor lines.
        self.assertEqual(vs.grade((8, 0, 2, 0), 25624321)[0], "VULNERABLE")
        self.assertEqual(vs.grade((8, 0, 2, 600))[0], "VULNERABLE")
        self.assertEqual(vs.grade((8, 0, 1, 0))[0], "VULNERABLE")

    def test_seven_has_no_public_fix(self):
        self.assertEqual(vs.grade((7, 0, 3, 0))[0], "VULNERABLE")
        self.assertEqual(vs.grade((7, 0, 3, 0), 24927011)[0], "VULNERABLE")

    def test_six_and_older_presumed_affected(self):
        self.assertEqual(vs.grade((6, 7, 0, 0))[0], "VULNERABLE")
        self.assertEqual(vs.grade((6, 5, 0, 0))[0], "VULNERABLE")

    def test_newer_than_table_is_unknown(self):
        self.assertEqual(vs.grade((9, 2, 0, 0))[0], "UNKNOWN")
        self.assertEqual(vs.grade((10, 0, 0, 0))[0], "UNKNOWN")

    def test_no_version(self):
        self.assertEqual(vs.grade(None)[0], "UNKNOWN")


class TestPerCve(unittest.TestCase):
    """The November-patch trap: per-CVE verdicts, never one verdict."""

    def test_november_91_build(self):
        per = vs.grade_all(vs.parse_version("9.1.1.0200"))
        self.assertEqual(per["CVE-2026-123890"]["verdict"], "FIXED")
        self.assertEqual(per["CVE-2026-123903"]["verdict"], "VULNERABLE")

    def test_november_90_build(self):
        per = vs.grade_all(vs.parse_version("9.0.2.0200"))
        self.assertEqual(per["CVE-2026-123890"]["verdict"], "FIXED")
        self.assertEqual(per["CVE-2026-123903"]["verdict"], "VULNERABLE")

    def test_december_floors_close_both(self):
        for version in ("9.1.2", "9.0.2.0300", "8.0 U3m"):
            per = vs.grade_all(vs.parse_version(version))
            self.assertEqual(per["CVE-2026-123890"]["verdict"], "FIXED",
                             version)
            self.assertEqual(per["CVE-2026-123903"]["verdict"], "FIXED",
                             version)

    def test_u3m_build_closes_both(self):
        per = vs.grade_all((8, 0, 3, 0), 25934264)
        self.assertEqual(per["CVE-2026-123890"]["verdict"], "FIXED")
        self.assertEqual(per["CVE-2026-123903"]["verdict"], "FIXED")

    def test_seven_open_to_both(self):
        per = vs.grade_all((7, 0, 3, 0), 24927011)
        self.assertEqual(per["CVE-2026-123890"]["verdict"], "VULNERABLE")
        self.assertEqual(per["CVE-2026-123903"]["verdict"], "VULNERABLE")

    def test_six_presumed_123890_unlisted_123903(self):
        per = vs.grade_all((6, 7, 0, 0))
        self.assertEqual(per["CVE-2026-123890"]["verdict"], "VULNERABLE")
        self.assertEqual(per["CVE-2026-123903"]["verdict"], "UNKNOWN")
        self.assertEqual(vs.grade((6, 7, 0, 0))[0], "VULNERABLE")


class TestParseServiceContent(unittest.TestCase):
    def test_vcenter_response(self):
        about = vs.parse_service_content(soap_response())
        self.assertIsNotNone(about)
        api_type, full_name, version, build = about
        self.assertEqual(api_type, "VirtualCenter")
        self.assertEqual(version, "8.0.3.0")
        self.assertEqual(build, "25600417")

    def test_no_about(self):
        self.assertIsNone(vs.parse_service_content("<html>nope</html>"))
        self.assertIsNone(vs.parse_service_content(""))


class TestProbeUrl(unittest.TestCase):
    def test_vulnerable_vcenter(self):
        server, base = serve(make_handler(soap_response()))
        try:
            result = vs.probe_url(base)
        finally:
            server.shutdown()
        self.assertTrue(result["is_vcenter"])
        self.assertEqual(result["version"], "8.0.3.0")
        self.assertEqual(result["build"], "25600417")
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertFalse(result["vmdir_2012"])

    def test_fixed_vcenter(self):
        body = soap_response(version="8.0.3.0", build="25934264",
                             full_name="VMware vCenter Server 8.0.3.0 "
                             "build-25934264")
        server, base = serve(make_handler(body))
        try:
            result = vs.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "FIXED")

    def test_november_91_vcenter_still_open_to_123903(self):
        body = soap_response(version="9.1.1.0", build="25901347",
                             full_name="VMware vCenter Server 9.1.1.0 "
                             "build-25901347")
        server, base = serve(make_handler(body))
        try:
            result = vs.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(
            result["cve_verdicts"]["CVE-2026-123890"]["verdict"], "FIXED")
        self.assertEqual(
            result["cve_verdicts"]["CVE-2026-123903"]["verdict"],
            "VULNERABLE")
        self.assertEqual(sorted(result["vmdir_ldap"]), ["389", "636"])

    def test_fixed_vcenter_912(self):
        body = soap_response(version="9.1.2.0", build="25946533",
                             full_name="VMware vCenter Server 9.1.2.0 "
                             "build-25946533")
        server, base = serve(make_handler(body))
        try:
            result = vs.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "FIXED")

    def test_vcenter_70(self):
        body = soap_response(version="7.0.3.0", build="24927011",
                             full_name="VMware vCenter Server 7.0.3.0 "
                             "build-24927011")
        server, base = serve(make_handler(body))
        try:
            result = vs.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "VULNERABLE")

    def test_esxi_not_applicable(self):
        body = soap_response(api_type="HostAgent", version="8.0.3.0",
                             build="24759829",
                             full_name="VMware ESXi 8.0.3 build-24759829")
        server, base = serve(make_handler(body))
        try:
            result = vs.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "NOT_APPLICABLE")

    def test_not_vcenter(self):
        server, base = serve(make_handler(None))
        try:
            result = vs.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "NOT_VCENTER")

    def test_no_about_info(self):
        server, base = serve(make_handler("<html>hello</html>"))
        try:
            result = vs.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_unreachable(self):
        result = vs.probe_url("http://127.0.0.1:1")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("unreachable", result["detail"])

    def test_port_2012_reachable(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 2012))
            listener.listen(1)
        except OSError:
            self.skipTest("port 2012 already in use in this environment")
        try:
            reachable, _detail = vs.check_port_2012("127.0.0.1")
            self.assertTrue(reachable)
        finally:
            listener.close()


class TestLocal(unittest.TestCase):
    VPXD_VULN = (
        "[Originator@6876 sub=Default] Log for VMware VirtualCenter, "
        "version 8.0.3.0 build-25600417\n"
        "vpxd started\n"
    )
    VPXD_FIXED = (
        "[Originator@6876 sub=Default] Log for VMware VirtualCenter, "
        "version 8.0.3.0 build-25934264\n"
    )
    VMDIRD_CLEAN = "vmdird started, listening on 2012\n"
    VMDIRD_IOC = (
        "vmdird started, listening on 2012\n"
        "session created for administrator@vsphere.local from 10.0.0.5\n"
        "BONESAW activity detected in rpc_srp_verifier path\n"
        "SLIMSAVAGE webshell ActiveSer.jsp dropped\n"
    )

    def _bundle(self, vpxd, vmdird=None, webshell=False):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        (root / "vpxd").mkdir()
        (root / "vpxd" / "vpxd.log").write_text(vpxd)
        if vmdird is not None:
            (root / "vmdird").mkdir()
            (root / "vmdird" / "vmdird.log").write_text(vmdird)
        if webshell:
            (root / "webapps").mkdir()
            (root / "webapps" / "ActiveSer.jsp").write_text("<% out; %>")
        return tmp, root

    def test_local_vulnerable(self):
        tmp, root = self._bundle(self.VPXD_VULN, self.VMDIRD_CLEAN)
        try:
            result = vs.read_local(str(root))
        finally:
            tmp.cleanup()
        self.assertEqual(result["version"], "8.0.3.0")
        self.assertEqual(result["build"], "25600417")
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["ioc_hits"], [])

    def test_local_fixed(self):
        tmp, root = self._bundle(self.VPXD_FIXED, self.VMDIRD_CLEAN)
        try:
            result = vs.read_local(str(root))
        finally:
            tmp.cleanup()
        self.assertEqual(result["verdict"], "FIXED")

    def test_local_ioc_hits(self):
        tmp, root = self._bundle(self.VPXD_FIXED, self.VMDIRD_IOC)
        try:
            result = vs.read_local(str(root))
        finally:
            tmp.cleanup()
        kinds = [hit["kind"] for hit in result["ioc_hits"]]
        self.assertIn("BONESAW tool", kinds)
        self.assertIn("SLIMSAVAGE webshell", kinds)
        # IOC hits override a patched version: breached, not just unpatched.
        self.assertEqual(result["verdict"], "VULNERABLE")

    def test_local_svcmon_ioc(self):
        vmdird = ("vmdird started\n"
                  "user svcmon added to Administrators group\n")
        tmp, root = self._bundle(self.VPXD_FIXED, vmdird)
        try:
            result = vs.read_local(str(root))
        finally:
            tmp.cleanup()
        kinds = [hit["kind"] for hit in result["ioc_hits"]]
        self.assertTrue(any("svcmon" in kind for kind in kinds))
        self.assertEqual(result["verdict"], "VULNERABLE")

    def test_local_webshell_file(self):
        tmp, root = self._bundle(self.VPXD_FIXED, self.VMDIRD_CLEAN,
                                 webshell=True)
        try:
            result = vs.read_local(str(root))
        finally:
            tmp.cleanup()
        self.assertEqual(len(result["webshell_files"]), 1)
        self.assertIn("ActiveSer.jsp", result["webshell_files"][0])
        self.assertEqual(result["verdict"], "VULNERABLE")

    def test_local_vpxd_file_directly(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log",
                                         delete=False) as handle:
            handle.write(self.VPXD_VULN)
            path = handle.name
        try:
            result = vs.read_local(path)
        finally:
            Path(path).unlink()
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["build"], "25600417")

    def test_local_missing(self):
        result = vs.read_local("/nonexistent/path/xyz")
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_local_no_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = vs.read_local(tmp)
        self.assertEqual(result["verdict"], "UNKNOWN")


class TestCli(unittest.TestCase):
    def test_version_mode(self):
        self.assertEqual(vs.main(["--version", "8.0.3.0",
                                  "--build", "25600417"]),
                         vs.EXIT_VULNERABLE)
        # November build: 123890 fixed, 123903 open.
        self.assertEqual(vs.main(["--version", "9.1.1.0200"]),
                         vs.EXIT_VULNERABLE)
        self.assertEqual(vs.main(["--version", "9.1.2"]),
                         vs.EXIT_CLEAN)
        self.assertEqual(vs.main(["--version", "8.0.3.0"]),
                         vs.EXIT_UNKNOWN)

    def test_list_mode(self):
        self.assertEqual(vs.main(["--list"]), vs.EXIT_CLEAN)

    def test_inventory_json(self):
        inventory = [
            {"host": "vc-1", "version": "8.0.3.0", "build": 25600417},
            {"host": "vc-2", "version": "8.0.3.0", "build": 25934264},
            {"host": "vc-3", "version": "7.0.3.0"},
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            json.dump(inventory, handle)
            path = handle.name
        try:
            code = vs.main(["--inventory-json", path, "--json"])
        finally:
            Path(path).unlink()
        self.assertEqual(code, vs.EXIT_VULNERABLE)

    def test_fixed_table(self):
        table = vs.fixed_table()
        self.assertIn("9.1.1.0200",
                      table["cves"]["CVE-2026-123890"]["fixed"]
                      ["vCenter 9.1.x"])
        self.assertIn("9.1.2",
                      table["cves"]["CVE-2026-123903"]["fixed"]
                      ["vCenter 9.1.x"])
        self.assertIn("25934264",
                      table["cves"]["CVE-2026-123903"]["fixed"]
                      ["vCenter 8.0"])
        self.assertIn("123903", table["trap"])


if __name__ == "__main__":
    unittest.main()
