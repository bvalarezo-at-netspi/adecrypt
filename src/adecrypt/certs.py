# -*- coding: utf-8 -*-
"""TLS identity loading (PFX/PEM/CRT) and certificate selection by SNI.

New: accepts the `.pfx` produced by certipy directly, so there is no longer any
need to extract the key and the cert by hand. PEM/CRT (+ .key) are still supported.
"""
import datetime
import os
import socket
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from .logging_utils import log

_PEM_ENC = serialization.Encoding.PEM


# --------------------------------------------------------------------------- #
# Low-level loading -> (cert_pem, key_pem)
# --------------------------------------------------------------------------- #
def _pfx_to_pem(data, password):
    key, cert, chain = pkcs12.load_key_and_certificates(data, password)
    if cert is None or key is None:
        raise ValueError("PFX without certificate or without key")
    cert_pem = cert.public_bytes(_PEM_ENC)
    for c in (chain or []):                       # append the chain if present
        cert_pem += c.public_bytes(_PEM_ENC)
    key_pem = key.private_bytes(_PEM_ENC,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert_pem, key_pem


def load_identity(path, key_path=None, pfx_pass=None):
    """Return (cert_pem: bytes, key_pem: bytes) from .pfx/.p12 OR .pem/.crt(+.key)."""
    with open(path, "rb") as f:
        data = f.read()
    if path.lower().endswith((".pfx", ".p12")):
        pw = pfx_pass.encode() if pfx_pass else None
        return _pfx_to_pem(data, pw)
    # PEM/CRT: the cert is in `path`, the key in key_path (or in the same file)
    cert_pem = data
    if key_path:
        with open(key_path, "rb") as f:
            key_pem = f.read()
    elif b"PRIVATE KEY" in data:
        key_pem = data                            # cert+key in the same PEM
    else:
        raise ValueError(f"private key not found for {path} "
                         f"(provide --key or a PEM containing the key)")
    return cert_pem, key_pem


def san_dns_names(cert_pem):
    """Extract the DNS names from the SAN (useful to name/associate certs)."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return [n.lower() for n in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:
        return []


def enable_keylog(ctx):
    """If $SSLKEYLOGFILE is set, export the TLS keys (Wireshark decryption)."""
    path = os.environ.get("SSLKEYLOGFILE")
    if path:
        try:
            ctx.keylog_filename = path
        except Exception:
            pass
    return ctx


def upstream_context(alpn=None):
    """Client context (toward the real server): validation disabled + keylog."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return enable_keylog(ctx)


def context_from_pfx(path, pfx_pass=None, alpn=None):
    """Ready-to-use server SSLContext from a .pfx/.pem (cert generated on the fly)."""
    cert_pem, key_pem = load_identity(path, None, pfx_pass)
    return _context_from_pem(cert_pem, key_pem, alpn)


def placeholder_context(alpn=None):
    """Throwaway self-signed context: starts the handshake in fully dynamic mode
    (no static cert provided). The real ESC17 cert is then installed by the SNI
    callback. This cert is only presented to the (rare) HTTPS clients without SNI."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.utcnow()
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=825))
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(_PEM_ENC)
    key_pem = key.private_bytes(_PEM_ENC, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return _context_from_pem(cert_pem, key_pem, alpn)


def _context_from_pem(cert_pem, key_pem, alpn=None):
    """Build a server SSLContext from in-memory PEM data (via a temporary file)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    fd, tmp = tempfile.mkstemp(prefix="adecrypt_", suffix=".pem")
    try:
        os.write(fd, cert_pem + b"\n" + key_pem)
        os.close(fd)
        os.chmod(tmp, 0o600)
        ctx.load_cert_chain(tmp)
    finally:
        try:
            os.unlink(tmp)                        # the context has already loaded the key
        except OSError:
            pass
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return enable_keylog(ctx)


# --------------------------------------------------------------------------- #
# Certificate store: selection by SNI + default
# --------------------------------------------------------------------------- #
class CertStore:
    """
    Accepted sources:
      - certdir: one file per host, named after the FQDN (= SNI):
          <fqdn>.pfx  |  <fqdn>.pem [+ <fqdn>.key]  |  <fqdn>.crt [+ <fqdn>.key]
      - default identity (fallback): pfx OR cert(+key)
    """

    def __init__(self, certdir=None, cert=None, key=None, pfx=None,
                 pfx_pass=None, alpn=None, dc_map=None, dyn=None,
                 fqdn_map=None, dyn_ptr=False):
        self.alpn = alpn
        self.contexts = {}         # sni(lower) -> SSLContext
        self.by_ip = {}            # dest_ip -> SSLContext (reliable selection in LDAPS)
        self.default = None
        self.dyn = dyn             # CertCache | None: on-the-fly cert generation
        self.fqdn_map = {k: v for k, v in (fqdn_map or {}).items()}   # ip -> fqdn (override)
        self.dyn_ptr = dyn_ptr     # derive the FQDN via PTR when the IP is unknown

        if certdir and os.path.isdir(certdir):
            self._load_dir(certdir, pfx_pass)

        for ip, (path, pw) in (dc_map or {}).items():        # --dc IP:PFX (multi-DC)
            try:
                cert_pem, key_pem = load_identity(path, None, pw or pfx_pass)
                ctx = _context_from_pem(cert_pem, key_pem, alpn)
            except Exception as e:
                raise RuntimeError(f"--dc {ip}:{path} unreadable: {e}")
            self.by_ip[ip] = ctx
            for name in san_dns_names(cert_pem):
                self.contexts.setdefault(name, ctx)
            if self.default is None:
                self.default = ctx                           # first DC = default fallback
            log.info("[CERT] DC %s -> %s (SAN: %s)", ip, os.path.basename(path),
                     ", ".join(san_dns_names(cert_pem)) or "?")

        default_src = pfx or cert
        if default_src:
            cert_pem, key_pem = load_identity(default_src, key, pfx_pass)
            self.default = _context_from_pem(cert_pem, key_pem, alpn)
            for name in san_dns_names(cert_pem):   # also index by SAN
                self.contexts.setdefault(name, self.default)
            log.info("[CERT] default identity loaded from %s "
                     "(SAN: %s)", os.path.basename(default_src),
                     ", ".join(san_dns_names(cert_pem)) or "?")

        if not self.contexts and not self.default:
            if self.dyn is not None:
                self.default = placeholder_context(alpn)   # throwaway base, SNI installs the real cert
                log.info("[CERT] 100%% dynamic mode: the ESC17 cert is generated per "
                         "connection (SNI). Self-signed base for clients without SNI.")
            else:
                raise RuntimeError("no certificate (--certdir, --pfx, --cert/--key "
                                   "or --ca-* options for dynamic generation)")

    def _load_dir(self, certdir, pfx_pass):
        for f in sorted(os.listdir(certdir)):
            low = f.lower()
            if low.endswith((".pfx", ".p12")):
                stem = f[:-4]
                src, key = os.path.join(certdir, f), None
            elif low.endswith((".pem", ".crt")):
                stem = f[:-4]
                key = os.path.join(certdir, stem + ".key")
                src = os.path.join(certdir, f)
                if not os.path.exists(key):
                    log.warning("[CERT] %s ignored (%s.key missing)", f, stem)
                    continue
            else:
                continue
            try:
                cert_pem, key_pem = load_identity(src, key, pfx_pass)
                ctx = _context_from_pem(cert_pem, key_pem, self.alpn)
            except Exception as e:
                log.warning("[CERT] %s unreadable: %s", f, e)
                continue
            # index by file name AND by SAN(s)
            self.contexts[stem.lower()] = ctx
            for name in san_dns_names(cert_pem):
                self.contexts.setdefault(name, ctx)
            log.info("[CERT] loaded %s (SNI: %s)", f,
                     ", ".join({stem.lower(), *san_dns_names(cert_pem)}))

    def _sni_callback(self, sslsock, servername, _ctx):
        try:
            sslsock._adecrypt_sni = servername
        except Exception:
            pass
        if servername:
            c = self.contexts.get(servername.lower())
            if c is None and self.dyn is not None:      # generate the ESC17 cert for this SNI
                c = self.dyn.context(servername)
                if c is not None:
                    self.contexts[servername.lower()] = c
            if c:
                sslsock.context = c
                return
        if self.default:
            sslsock.context = self.default

    def _dyn_context_for_ip(self, ip):
        """Last resort (no known cert for the IP): derive the FQDN and generate."""
        if self.dyn is None:
            return None
        fqdn = self.fqdn_map.get(ip)
        if not fqdn and self.dyn_ptr:
            try:
                fqdn = socket.gethostbyaddr(ip)[0]
            except Exception:
                fqdn = None
        if not fqdn:
            return None
        ctx = self.dyn.context(fqdn)
        if ctx is not None:
            self.by_ip[ip] = ctx
        return ctx

    def base_context(self):
        """Entry context (wires up the SNI callback)."""
        base = self.default or next(iter(self.contexts.values()))
        base.sni_callback = self._sni_callback
        return base

    def is_internal(self, host):
        """Name within the internal scope? (True if no dynamic filter is active)."""
        if self.dyn is None or not getattr(self.dyn, "allow", None):
            return True
        return self.dyn.is_internal(host)

    def context_for_ip(self, ip):
        """Cert dedicated to this DC IP (--dc) if known, otherwise SNI/default fallback.
        Reliable in LDAPS where the SNI is often absent."""
        ctx = self.by_ip.get(ip)
        if ctx is not None:
            return ctx
        ctx = self._dyn_context_for_ip(ip)             # on-the-fly generation if enabled
        return ctx if ctx is not None else self.base_context()

    def single_context(self):
        """A single static context (single-host / single-cert mode)."""
        return self.default or next(iter(self.contexts.values()))
