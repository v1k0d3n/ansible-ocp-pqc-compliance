"""The TLS and SSH probes: what we send, how answers are read, and that unclear answers never count."""
import shutil
import socket
import struct
import subprocess
import threading
import time

import pytest
from conftest import ROOT  # noqa: F401  (sets sys.path)

from ansible_collections.v1k0d3n.ocp_pqc.plugins.module_utils import pqc_probe as P


# --------------------------------------------------------------------------
# A local server that answers with exact bytes
# --------------------------------------------------------------------------

class FakeServer:
    """Accepts connections on 127.0.0.1 and answers each with respond(data_received)."""

    def __init__(self, respond, banner=None):
        self.respond, self.banner, self.received = respond, banner, []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c:
                c.settimeout(2)
                try:
                    if self.banner:
                        c.sendall(self.banner)
                    data = c.recv(65536)
                    self.received.append(data)
                    c.sendall(self.respond(data))
                    time.sleep(0.05)
                except OSError:
                    pass

    def close(self):
        self.sock.close()


def record(rtype, body):
    return struct.pack("!BHH", rtype, 0x0303, len(body)) + body


def alert(code):
    return record(21, bytes([2, code]))


def server_hello(version=0x0303, suite=0xC02F, hrr=False, group=None, legacy=0x0303):
    exts = b""
    if version == 0x0304:
        exts += struct.pack("!HHH", 0x002B, 2, 0x0304)
    if group is not None:
        exts += struct.pack("!HHH", 0x0033, 2, group)
    random = P.HRR_RANDOM if hrr else b"\x11" * 32
    body = struct.pack("!H", legacy if version == 0x0304 else version) + random + b"\x00"
    body += struct.pack("!H", suite) + b"\x00" + struct.pack("!H", len(exts)) + exts
    return record(22, b"\x02" + struct.pack("!I", len(body))[1:] + body)


def parse_client_hello(data):
    """(legacy_version, suites, {ext: body}) of a ClientHello record."""
    assert data[0] == 22
    hs = data[5:]
    assert hs[0] == 1
    b = hs[4:]
    legacy = struct.unpack("!H", b[:2])[0]
    p = 34
    p += 1 + b[p]
    n = struct.unpack("!H", b[p:p + 2])[0]
    suites = [struct.unpack("!H", b[p + 2 + i:p + 4 + i])[0] for i in range(0, n, 2)]
    p += 2 + n
    p += 1 + b[p]
    end = p + 2 + struct.unpack("!H", b[p:p + 2])[0]
    p += 2
    exts = {}
    while p < end:
        code, ln = struct.unpack("!HH", b[p:p + 4])
        exts[code] = b[p + 4:p + 4 + ln]
        p += 4 + ln
    return legacy, suites, exts


def offered_groups(exts):
    body = exts[0x000A][2:]
    return [struct.unpack("!H", body[i:i + 2])[0] for i in range(0, len(body), 2)]


# --------------------------------------------------------------------------
# What we send
# --------------------------------------------------------------------------

def test_tls13_hello_sends_no_key_share_and_only_tls13():
    legacy, suites, exts = parse_client_hello(P.client_hello(0x0304, [P.GROUPS["X25519MLKEM768"]], P.TLS13_SUITES,
                                                             sni="probe.example.test"))
    assert legacy == 0x0303
    assert exts[0x002B] == b"\x02\x03\x04"  # supported_versions: TLS 1.3 only
    assert exts[0x0033] == b"\x00\x00"  # key_share: empty, so no key is ever exchanged
    assert offered_groups(exts) == [0x11EC]
    assert b"probe.example.test" in exts[0x0000]
    assert suites == P.TLS13_SUITES


def test_tls12_hello_has_no_tls13_extensions():
    legacy, _, exts = parse_client_hello(P.client_hello(0x0303, [0x0017], P.ECDHE_RSA_SUITES))
    assert legacy == 0x0303 and 0x002B not in exts and 0x0033 not in exts


def test_group_code_points_match_iana():
    # IANA TLS Supported Groups registry.
    assert P.GROUPS["X25519MLKEM768"] == 4588 and P.GROUPS["SecP256r1MLKEM768"] == 4587
    assert P.GROUPS["SecP384r1MLKEM1024"] == 4589 and P.GROUPS["MLKEM1024"] == 514
    assert P.GROUPS["X25519"] == 29 and P.GROUPS["secp256r1"] == 23 and P.GROUPS["ffdhe3072"] == 257
    assert len(set(P.GROUPS.values())) == len(P.GROUPS)


def test_every_probe_group_is_in_the_cbom_registry():
    from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils import cbom
    assert {g.lower() for g in P.GROUPS} <= set(cbom.TLS_GROUPS)


# --------------------------------------------------------------------------
# How answers are read
# --------------------------------------------------------------------------

def fake_hello(answers):
    """A tls_hello stand-in: answers[(version, tuple(groups))] or a default."""
    calls = []

    def hello(host, port, version, groups, suites, sni=None, timeout=5.0):
        calls.append((version, tuple(groups), tuple(suites)))
        return answers(version, groups, suites)
    hello.calls = calls
    return hello


def tls13_server(accepted, chosen=None):
    """A TLS 1.3-only server accepting `accepted` group code points."""
    def answers(version, groups, suites):
        if version != 0x0304:
            return {"alert": 70}
        ok = [g for g in groups if g in accepted]
        if not ok:
            return {"alert": 40}
        pick = chosen if chosen in ok else ok[0]
        return {"version": 0x0304, "suite": 0x1301, "hrr": True, "group": pick}
    return answers


def test_tls13_only_server():
    hello = fake_hello(tls13_server([0x11EC, 0x001D]))
    r = P.probe_tls("h", 1, pause=0, hello=hello)
    assert r["versions"] == {"TLSv1.3": True, "TLSv1.2": False, "TLSv1.1": False, "TLSv1.0": False}
    assert [g for g, v in r["groups_tls13"].items() if v] == ["X25519MLKEM768", "X25519"]
    assert r["chosen_tls13"] == "X25519MLKEM768" and r["error"] is None and not r["inconclusive"]
    assert r["groups_tls12"] == {}  # TLS 1.2 refused: no TLS 1.2 group probes
    assert r["probes"] == 4 + len(P.GROUPS)


def test_unreachable_stops_after_one_connection():
    hello = fake_hello(lambda *a: {"error": "cannot connect: refused", "unreachable": True})
    r = P.probe_tls("h", 1, pause=0, hello=hello)
    assert r["probes"] == 1 and "cannot connect" in r["error"]


def test_unexpected_alert_is_inconclusive_never_refused():
    def answers(version, groups, suites):
        if version != 0x0304:
            return {"alert": 70}
        if groups == [0x11EC]:
            return {"alert": 50}  # decode_error: maybe our fault, so no verdict
        return {"version": 0x0304, "suite": 0x1301, "hrr": True, "group": groups[0]}
    r = P.probe_tls("h", 1, pause=0, hello=fake_hello(answers))
    assert r["groups_tls13"]["X25519MLKEM768"] is None
    assert "decode_error" in r["inconclusive"]["TLSv1.3 X25519MLKEM768"]


def test_hrr_naming_a_group_not_offered_is_inconclusive():
    def answers(version, groups, suites):
        if version != 0x0304:
            return {"alert": 70}
        return {"version": 0x0304, "suite": 0x1301, "hrr": True, "group": 0x001D}  # always X25519
    r = P.probe_tls("h", 1, pause=0, hello=fake_hello(answers))
    assert r["groups_tls13"]["X25519"] is True
    assert r["groups_tls13"]["X25519MLKEM768"] is None


def test_chosen_group_must_be_accepted_alone():
    def answers(version, groups, suites):
        if version != 0x0304:
            return {"alert": 70}
        if len(groups) > 1:
            return {"version": 0x0304, "suite": 0x1301, "hrr": True, "group": 0x11EC}
        return {"alert": 40}  # but refuses it alone: inconsistent
    r = P.probe_tls("h", 1, pause=0, hello=fake_hello(answers))
    assert "inconsistent" in r["error"]


def test_tls12_groups_follow_the_certificate_type():
    def answers(version, groups, suites):
        if version == 0x0304:
            return {"alert": 70}
        if version != 0x0303:
            return {"alert": 70}
        if len(groups) > 1:
            return {"version": 0x0303, "suite": 0xC02B}  # chose ECDHE-ECDSA: an ECDSA certificate
        return {"version": 0x0303, "suite": suites[0]} if groups == [0x0017] else {"alert": 40}
    hello = fake_hello(answers)
    r = P.probe_tls("h", 1, pause=0, hello=hello)
    assert r["tls12_auth"] == "ECDSA"
    assert r["groups_tls12"]["secp256r1"] is True
    # With an ECDSA certificate a refusal may be about its curve: no verdict.
    assert r["groups_tls12"]["X25519"] is None and "certificate" in r["inconclusive"]["TLSv1.2 X25519"]
    group_probes = [c for c in hello.calls if len(c[1]) == 1]
    assert all(set(c[2]) == set(P.ECDHE_ECDSA_SUITES) for c in group_probes)


def test_tls12_rsa_certificate_refusals_count():
    def answers(version, groups, suites):
        if version != 0x0303:
            return {"alert": 70}
        if len(groups) > 1:
            return {"version": 0x0303, "suite": 0xC02F}
        return {"version": 0x0303, "suite": suites[0]} if groups == [0x001D] else {"alert": 40}
    r = P.probe_tls("h", 1, pause=0, hello=fake_hello(answers))
    assert r["tls12_auth"] == "RSA"
    assert r["groups_tls12"] == {"X25519": True, "X448": False, "secp256r1": False, "secp384r1": False,
                                 "secp521r1": False}


def test_server_answering_a_different_version_is_inconclusive():
    def answers(version, groups, suites):
        return {"version": 0x0303, "suite": 0xC02F}  # always TLS 1.2
    r = P.probe_tls("h", 1, pause=0, hello=fake_hello(answers))
    assert r["versions"]["TLSv1.2"] is True
    assert r["versions"]["TLSv1.1"] is None and r["versions"]["TLSv1.0"] is None
    assert r["versions"]["TLSv1.3"] is None


def test_not_tls_at_all_is_an_error():
    srv = FakeServer(lambda data: b"HTTP/1.1 400 Bad Request\r\n\r\n")
    try:
        r = P.probe_tls("127.0.0.1", srv.port, pause=0, timeout=2)
    finally:
        srv.close()
    assert r["error"] and "no clear answer" in r["error"]
    assert not any(r["versions"].values())


def test_reads_real_bytes_hrr_and_alert():
    def respond(data):
        _, _, exts = parse_client_hello(data)
        if 0x002B not in exts:
            return alert(70)
        groups = offered_groups(exts)
        if 0x11EC in groups:
            return server_hello(0x0304, 0x1301, hrr=True, group=0x11EC)
        return alert(40)
    srv = FakeServer(respond)
    try:
        r = P.probe_tls("127.0.0.1", srv.port, pause=0, timeout=2)
    finally:
        srv.close()
    assert r["versions"]["TLSv1.3"] is True and r["versions"]["TLSv1.2"] is False
    assert [g for g, v in r["groups_tls13"].items() if v] == ["X25519MLKEM768"]
    assert r["error"] is None


def test_parse_rejects_truncated_server_hello():
    with pytest.raises(P.ProbeError):
        P.parse_server_hello(b"\x03\x03" + b"\x00" * 10)


# --------------------------------------------------------------------------
# SSH
# --------------------------------------------------------------------------

def kexinit_packet(kex, hostkeys):
    lists = [kex, hostkeys, ["aes256-gcm@openssh.com"], ["aes256-gcm@openssh.com"], ["hmac-sha2-256"],
             ["hmac-sha2-256"], ["none"], ["none"], [], []]
    payload = b"\x14" + b"\x00" * 16
    for item in lists:
        text = ",".join(item).encode()
        payload += struct.pack("!I", len(text)) + text
    payload += b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - (len(payload) + 5) % 8 + 4
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def test_ssh_reads_the_offer_and_sends_only_a_version_line():
    srv = FakeServer(lambda data: kexinit_packet(["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"],
                                                 ["ssh-ed25519", "rsa-sha2-512"]),
                     banner=b"Some pre-banner text\r\nSSH-2.0-OpenSSH_9.9\r\n")
    try:
        r = P.probe_ssh("127.0.0.1", srv.port, timeout=2)
        time.sleep(0.1)
    finally:
        srv.close()
    assert r["server_version"] == "SSH-2.0-OpenSSH_9.9"
    assert r["kex"][0] == "mlkem768x25519-sha256" and r["host_key_algorithms"] == ["ssh-ed25519", "rsa-sha2-512"]
    assert srv.received == [P.CLIENT_BANNER]  # nothing but our version line: no KEXINIT, no login


def test_ssh_not_an_ssh_server():
    srv = FakeServer(lambda data: b"", banner=b"220 smtp ready\r\n" * 30)
    try:
        r = P.probe_ssh("127.0.0.1", srv.port, timeout=2)
    finally:
        srv.close()
    assert "error" in r


def test_ssh_unreachable():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    r = P.probe_ssh("127.0.0.1", port, timeout=1)
    assert r.get("unreachable") and "cannot connect" in r["error"]


# --------------------------------------------------------------------------
# Against real OpenSSL servers, when an openssl binary is available
# --------------------------------------------------------------------------

OPENSSL = shutil.which("openssl")


def _openssl_has(group):
    if not OPENSSL:
        return False
    out = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, text=True).stdout
    return group.lower() in out.lower()


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    if not OPENSSL:
        pytest.skip("no openssl binary")
    d = tmp_path_factory.mktemp("certs")
    for name, alg in (("ec", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                      ("rsa", ["-newkey", "rsa:2048"])):
        subprocess.run([OPENSSL, "req", "-x509", *alg, "-nodes", "-keyout", str(d / (name + ".key")),
                        "-out", str(d / (name + ".crt")), "-days", "1", "-subj", "/CN=probe-test"],
                       check=True, capture_output=True)
    return d


def _run_server(certs, kind, args):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    proc = subprocess.Popen([OPENSSL, "s_server", "-quiet", "-accept", str(port), "-cert", str(certs / (kind + ".crt")),
                             "-key", str(certs / (kind + ".key"))] + args,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    return proc, port


def _accepted(r, key):
    return sorted(g for g, v in r[key].items() if v)


def test_openssl_tls13_and_tls12_classical(certs):
    proc, port = _run_server(certs, "rsa", ["-groups", "secp384r1:X25519", "-no_tls1", "-no_tls1_1"])
    try:
        r = P.probe_tls("127.0.0.1", port, pause=0)
    finally:
        proc.terminate()
        proc.wait()
    assert r["versions"] == {"TLSv1.3": True, "TLSv1.2": True, "TLSv1.1": False, "TLSv1.0": False}
    assert _accepted(r, "groups_tls13") == ["X25519", "secp384r1"]
    assert _accepted(r, "groups_tls12") == ["X25519", "secp384r1"]
    assert not r["inconclusive"] and r["error"] is None


def test_openssl_ecdsa_certificate_tls12_refusals_are_inconclusive(certs):
    proc, port = _run_server(certs, "ec", ["-tls1_2", "-groups", "secp256r1"])
    try:
        r = P.probe_tls("127.0.0.1", port, pause=0)
    finally:
        proc.terminate()
        proc.wait()
    assert r["versions"]["TLSv1.3"] is False and r["versions"]["TLSv1.2"] is True
    assert r["groups_tls12"]["secp256r1"] is True
    assert all(v is None for g, v in r["groups_tls12"].items() if g != "secp256r1")


@pytest.mark.skipif(not _openssl_has("X25519MLKEM768"), reason="openssl without ML-KEM hybrids")
def test_openssl_mlkem(certs):
    proc, port = _run_server(certs, "ec", ["-tls1_3", "-groups", "SecP384r1MLKEM1024:X25519"])
    try:
        r = P.probe_tls("127.0.0.1", port, pause=0)
    finally:
        proc.terminate()
        proc.wait()
    assert _accepted(r, "groups_tls13") == ["SecP384r1MLKEM1024", "X25519"]
    assert r["chosen_tls13"] == "SecP384r1MLKEM1024"


def test_no_module_returns_a_key_named_results():
    """ansible-core up to 2.18 renames "results" in a module's return to
    "ansible_module_results". On AAP 2.7 (ansible-core 2.16) the measure role
    then read nothing and reported every endpoint as not measured."""
    import re
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[2] / "collections/ansible_collections/v1k0d3n/ocp_pqc"
    modules = sorted((root / "plugins/modules").glob("*.py"))
    assert modules
    for path in modules:
        text = path.read_text()
        returned = yaml.safe_load(re.search(r'RETURN = r"""(.*?)"""', text, re.S).group(1)) or {}
        assert "results" not in returned, path.name
        assert not re.search(r"exit_json\([^)]*\bresults=", text), path.name
    tasks = (root / "roles/measure/tasks/main.yml").read_text()
    assert "pqc_measure_raw.measured" in tasks and "pqc_measure_raw.results" not in tasks
    assert "that: pqc_measure_raw.measured is defined" in tasks
