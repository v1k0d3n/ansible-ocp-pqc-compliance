# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-compliance
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Read what a TLS or SSH server offers, without logging in or finishing a handshake.

TLS: each probe sends one ClientHello and reads the server's first answer.
A TLS 1.3 probe sends no key share, so a server that accepts the offered
group answers with a HelloRetryRequest naming it, and one that does not
answers with an alert. No key is ever exchanged and no certificate is read.

SSH: read the server's version line and its first KEXINIT message, which
the server sends before any authentication, then close.

Only clear answers count. A server that accepts or names something we did
not offer, or answers in an unexpected way, makes the probe "inconclusive",
never "accepted" or "rejected". Standard library only (runs in any
execution environment).
"""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import hashlib
import os
import socket
import struct
import time

# IANA TLS Supported Groups registry.
GROUPS = {
    "X25519MLKEM768": 0x11EC, "SecP256r1MLKEM768": 0x11EB, "SecP384r1MLKEM1024": 0x11ED,
    "MLKEM512": 0x0200, "MLKEM768": 0x0201, "MLKEM1024": 0x0202,
    "X25519": 0x001D, "X448": 0x001E,
    "secp256r1": 0x0017, "secp384r1": 0x0018, "secp521r1": 0x0019,
    "brainpoolP256r1tls13": 0x001F, "brainpoolP384r1tls13": 0x0020, "brainpoolP512r1tls13": 0x0021,
    "ffdhe2048": 0x0100, "ffdhe3072": 0x0101, "ffdhe4096": 0x0102,
}
GROUP_NAMES = dict((v, k) for k, v in GROUPS.items())
# Groups that exist in TLS 1.2 ECDHE (RFC 8422, RFC 7748).
GROUPS_TLS12 = ["X25519", "X448", "secp256r1", "secp384r1", "secp521r1"]

VERSIONS = {"TLSv1.0": 0x0301, "TLSv1.1": 0x0302, "TLSv1.2": 0x0303, "TLSv1.3": 0x0304}

TLS13_SUITES = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305]
# ECDHE suites by certificate type. In TLS 1.2 the client's group list also
# limits the curve of an ECDSA certificate, so group probes use the suites
# that match the server's certificate type.
ECDHE_RSA_SUITES = [0xC02F, 0xC030, 0xCCA8, 0xC027, 0xC028, 0xC013, 0xC014]
ECDHE_ECDSA_SUITES = [0xC02B, 0xC02C, 0xCCA9, 0xC023, 0xC024, 0xC009, 0xC00A, 0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF]
ECDHE_SUITES = ECDHE_RSA_SUITES + ECDHE_ECDSA_SUITES
# A broad list for version probes: ECDHE, DHE and RSA key transport.
ALL_TLS12_SUITES = ECDHE_SUITES + [0x009E, 0x009F, 0x0067, 0x006B, 0x0033, 0x0039,
                                   0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x000A]
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B,
            0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906, 0x0203, 0x0201]

HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
ALERTS = {10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error",
          70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 109: "missing_extension",
          112: "unrecognized_name"}
# Alerts that mean "no" to what was offered. Anything else is inconclusive
# (it may mean the probe itself was malformed).
REFUSALS_GROUP = (40, 71)
REFUSALS_VERSION = (70, 40, 71)

MAX_READ = 65536


class ProbeError(Exception):
    pass


def _ext(code, body):
    return struct.pack("!HH", code, len(body)) + body


def _u16list(values, width=2):
    data = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H" if width == 2 else "!B", len(data)) + data


def client_hello(version, groups, suites, sni=None):
    """One ClientHello record. version: 0x0304 for TLS 1.3 (supported_versions,
    empty key_share), else the legacy version to offer."""
    exts = b""
    if sni:
        name = sni.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    exts += _ext(0x000A, _u16list(groups))
    exts += _ext(0x000B, b"\x01\x00")  # ec_point_formats: uncompressed
    exts += _ext(0x000D, _u16list(SIG_ALGS))
    exts += _ext(0x0017, b"")  # extended_master_secret
    exts += _ext(0xFF01, b"\x00")  # renegotiation_info (initial)
    if version == 0x0304:
        exts += _ext(0x002B, b"\x02\x03\x04")  # supported_versions: TLS 1.3 only
        exts += _ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes: psk_dhe_ke
        exts += _ext(0x0033, b"\x00\x00")  # key_share: none (forces HelloRetryRequest)
        legacy = 0x0303
    else:
        legacy = version
    body = struct.pack("!H", legacy) + os.urandom(32) + b"\x20" + os.urandom(32)
    body += _u16list(suites) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16" + struct.pack("!HH", 0x0301, len(hs)) + hs


def _recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ProbeError("connection closed by the server")
        data += chunk
    return data


def read_server_answer(sock):
    """The server's first answer: {'alert': n} or a parsed ServerHello."""
    hs = b""
    total = 0
    while True:
        head = _recv_exact(sock, 5)
        rtype, _rver, length = struct.unpack("!BHH", head)
        total += 5 + length
        if length > 18432 or total > MAX_READ:
            raise ProbeError("record too large")
        body = _recv_exact(sock, length)
        if rtype == 21:
            if len(body) < 2:
                raise ProbeError("short alert")
            return {"alert": body[1]}
        if rtype != 22:
            raise ProbeError("unexpected record type %d before ServerHello" % rtype)
        hs += body
        if len(hs) >= 4:
            mlen = struct.unpack("!I", b"\x00" + hs[1:4])[0]
            if len(hs) >= 4 + mlen:
                if hs[0] != 2:
                    raise ProbeError("first handshake message is type %d, not ServerHello" % hs[0])
                return parse_server_hello(hs[4:4 + mlen])


def parse_server_hello(b):
    if len(b) < 38:
        raise ProbeError("short ServerHello")
    version = struct.unpack("!H", b[0:2])[0]
    random = b[2:34]
    sid_len = b[34]
    p = 35 + sid_len
    if len(b) < p + 3:
        raise ProbeError("short ServerHello")
    suite = struct.unpack("!H", b[p:p + 2])[0]
    p += 3
    out = {"version": version, "suite": suite, "hrr": random == HRR_RANDOM, "group": None}
    if len(b) >= p + 2:
        ext_len = struct.unpack("!H", b[p:p + 2])[0]
        p += 2
        end = p + ext_len
        if end > len(b):
            raise ProbeError("ServerHello extensions overrun")
        while p + 4 <= end:
            code, elen = struct.unpack("!HH", b[p:p + 4])
            data = b[p + 4:p + 4 + elen]
            if len(data) != elen:
                raise ProbeError("ServerHello extension overrun")
            if code == 0x002B and elen == 2:
                out["version"] = struct.unpack("!H", data)[0]
            elif code == 0x0033 and elen >= 2:
                out["group"] = struct.unpack("!H", data[:2])[0]
            p += 4 + elen
    return out


def _connect(host, port, timeout):
    return socket.create_connection((host, port), timeout=timeout)


def tls_hello(host, port, version, groups, suites, sni=None, timeout=5.0):
    """Send one ClientHello; return the server's answer, or {'error': text}."""
    sock = None
    try:
        sock = _connect(host, port, timeout)
    except OSError as exc:
        return {"error": "cannot connect: %s" % (exc or exc.__class__.__name__), "unreachable": True}
    try:
        sock.settimeout(timeout)
        sock.sendall(client_hello(version, groups, suites, sni))
        return read_server_answer(sock)
    except (OSError, ProbeError) as exc:
        return {"error": str(exc) or exc.__class__.__name__}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _version_verdict(ans, offered):
    if "error" in ans:
        return None, ans["error"]
    if "alert" in ans:
        if ans["alert"] in REFUSALS_VERSION:
            return False, None
        return None, "alert %s" % ALERTS.get(ans["alert"], ans["alert"])
    if ans["version"] != offered:
        return None, "server answered with version 0x%04x" % ans["version"]
    return True, None


def _group13_verdict(ans, group):
    if "error" in ans:
        return None, ans["error"]
    if "alert" in ans:
        if ans["alert"] in REFUSALS_GROUP:
            return False, None
        return None, "alert %s" % ALERTS.get(ans["alert"], ans["alert"])
    if ans["version"] != 0x0304:
        return None, "server answered with version 0x%04x" % ans["version"]
    if not ans["hrr"] or ans["group"] != group:
        return None, "unexpected answer (no HelloRetryRequest for the offered group)"
    return True, None


def _group12_verdict(ans, suites, ecdsa):
    if "error" in ans:
        return None, ans["error"]
    if "alert" in ans:
        if ans["alert"] in REFUSALS_GROUP:
            if ecdsa:
                return None, "ECDSA certificate: a TLS 1.2 refusal may be about the certificate's curve"
            return False, None
        return None, "alert %s" % ALERTS.get(ans["alert"], ans["alert"])
    if ans["version"] != 0x0303 or ans["suite"] not in suites:
        return None, "unexpected answer (version 0x%04x, suite 0x%04x)" % (ans["version"], ans["suite"])
    return True, None


def probe_tls(host, port, sni=None, timeout=5.0, pause=0.1, hello=tls_hello):
    """What a TLS server accepts. Values: True accepted, False refused,
    None inconclusive (see 'inconclusive' for why). chosen_tls13 is the group
    the server picked when offered every group, post-quantum first: a
    server may honor the client's order, so it is not the server's own
    preference."""
    res = {"versions": {}, "groups_tls13": {}, "groups_tls12": {}, "chosen_tls13": None, "tls12_auth": None,
           "inconclusive": {}, "probes": 0, "error": None}

    def ask(*args):
        if res["probes"]:
            time.sleep(pause)
        res["probes"] += 1
        return hello(host, port, *args, sni=sni, timeout=timeout)

    all_groups = list(GROUPS.values())
    for name in ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0"):
        v = VERSIONS[name]
        if v == 0x0304:
            ans = ask(v, all_groups, TLS13_SUITES)
            ok, why = _version_verdict(ans, v)
            if ok and not ans.get("hrr"):
                ok, why = None, "ServerHello without a key share we sent"
            if ok:
                if ans["group"] in all_groups:
                    res["chosen_tls13"] = GROUP_NAMES[ans["group"]]
                else:
                    ok, why = None, "server named a group that was not offered"
        else:
            ans = ask(v, [GROUPS[g] for g in GROUPS_TLS12], ALL_TLS12_SUITES)
            ok, why = _version_verdict(ans, v)
            if ok and v == 0x0303:
                res["tls12_auth"] = "ECDSA" if ans["suite"] in ECDHE_ECDSA_SUITES else "RSA"
        res["versions"][name] = ok
        if why:
            res["inconclusive"][name] = why
        if ans.get("unreachable"):
            # Not reachable: stop after one connection attempt.
            res["error"] = ans["error"]
            return res
    if all(v is None for v in res["versions"].values()):
        res["error"] = "no clear answer to any TLS version (%s)" % res["inconclusive"].get("TLSv1.3", "?")
        return res
    if res["versions"].get("TLSv1.3"):
        for name, code in GROUPS.items():
            ok, why = _group13_verdict(ask(0x0304, [code], TLS13_SUITES), code)
            res["groups_tls13"][name] = ok
            if why:
                res["inconclusive"]["TLSv1.3 " + name] = why
        if res["chosen_tls13"] and res["groups_tls13"].get(res["chosen_tls13"]) is not True:
            res["error"] = "inconsistent answers: chosen group %s was not accepted alone" % res["chosen_tls13"]
    if res["versions"].get("TLSv1.2"):
        ecdsa = res["tls12_auth"] == "ECDSA"
        suites = ECDHE_ECDSA_SUITES if ecdsa else ECDHE_RSA_SUITES
        for name in GROUPS_TLS12:
            ok, why = _group12_verdict(ask(0x0303, [GROUPS[name]], suites), suites, ecdsa)
            res["groups_tls12"][name] = ok
            if why:
                res["inconclusive"]["TLSv1.2 " + name] = why
    return res


# --------------------------------------------------------------------------
# SSH
# --------------------------------------------------------------------------

CLIENT_BANNER = b"SSH-2.0-ocp_pqc_measure\r\n"
KEXINIT_LISTS = ("kex", "host_key_algorithms", "ciphers_c2s", "ciphers_s2c", "macs_c2s", "macs_s2c",
                 "compression_c2s", "compression_s2c")


def _read_line(sock, limit=8192):
    line = b""
    while not line.endswith(b"\n"):
        c = sock.recv(1)
        if not c:
            raise ProbeError("connection closed by the server")
        line += c
        if len(line) > limit:
            raise ProbeError("no SSH version line")
    return line


def parse_kexinit(payload):
    if not payload or payload[0] != 20:
        raise ProbeError("first message is not KEXINIT")
    p = 17
    out = {}
    for key in KEXINIT_LISTS:
        if p + 4 > len(payload):
            raise ProbeError("short KEXINIT")
        n = struct.unpack("!I", payload[p:p + 4])[0]
        p += 4
        if p + n > len(payload):
            raise ProbeError("KEXINIT name-list overrun")
        text = payload[p:p + n].decode("ascii")
        out[key] = [x for x in text.split(",") if x]
        p += n
    return out


def probe_ssh(host, port=22, timeout=5.0):
    """The server's version line and KEXINIT lists, or {'error': text}."""
    sock = None
    try:
        sock = _connect(host, port, timeout)
    except OSError as exc:
        return {"error": "cannot connect: %s" % (exc or exc.__class__.__name__), "unreachable": True}
    try:
        sock.settimeout(timeout)
        banner = None
        for _i in range(20):
            line = _read_line(sock)
            if line.startswith(b"SSH-"):
                banner = line.strip().decode("ascii", "replace")
                break
        if banner is None:
            raise ProbeError("no SSH version line")
        if not (banner.startswith("SSH-2.0-") or banner.startswith("SSH-1.99-")):
            raise ProbeError("not SSH 2: %s" % banner[:40])
        sock.sendall(CLIENT_BANNER)
        length = struct.unpack("!I", _recv_exact(sock, 4))[0]
        if length < 5 or length > 35000:
            raise ProbeError("bad packet length")
        packet = _recv_exact(sock, length)
        pad = packet[0]
        if pad + 1 > length:
            raise ProbeError("bad padding")
        out = parse_kexinit(packet[1:length - pad])
        out["server_version"] = banner
        return out
    except (OSError, ProbeError, UnicodeDecodeError) as exc:
        return {"error": str(exc) or exc.__class__.__name__}
    finally:
        try:
            sock.close()
        except OSError:
            pass
