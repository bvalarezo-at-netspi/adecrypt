"""adecrypt - ESC17-based MITM toolkit.

Transparent TLS interception of internal services signed by the enterprise PKI:
  - `https` mode: cleartext credential capture + NTLM relay (ntlmrelayx or internal LDAP shell)
  - `ldaps` mode: cleartext bind capture + NTLM/Kerberos session hijack
  - `rdp`   mode: NLA downgrade + CredSSP termination (cleartext password)

For use only in explicitly authorized penetration tests.
"""

__version__ = "0.1.0"
