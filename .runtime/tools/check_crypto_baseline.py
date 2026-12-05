"""Build-time floor for both OpenSSL copies; supplements, never replaces CVE scans."""
import re

# Official OpenSSL 2026-12-01 advisory fixes. Unknown release lines need review.
FLOORS={(3,0):24,(3,5):10,(4,0):4,(4,1):1}

def require_patched(text):
    match=re.fullmatch(r'OpenSSL ([0-9]+)\.([0-9]+)\.([0-9]+)(?: [A-Za-z0-9 ]+)?',text)
    if not match:raise ValueError('Unrecognized OpenSSL build')
    major,minor,patch=map(int,match.groups())
    if (major,minor) not in FLOORS or patch<FLOORS[(major,minor)]:
        raise ValueError('OpenSSL baseline requires security review or upgrade')
    return text

def main():
    import ssl
    from cryptography.hazmat.backends.openssl.backend import backend
    print('Python SSL:',require_patched(ssl.OPENSSL_VERSION))
    print('Cryptography SSL:',require_patched(backend.openssl_version_text()))

if __name__=='__main__':main()
