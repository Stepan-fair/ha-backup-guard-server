"""Minimal read-only DNS configuration for the confined Go transport."""
import ipaddress
import os
from pathlib import Path
import stat


def resolver_config(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=16384:
        raise ValueError('Resolver configuration is unavailable or too large')
    try:lines=raw.decode('ascii').splitlines()
    except UnicodeError:raise ValueError('Invalid resolver encoding') from None
    addresses=[]
    for line in lines:
        fields=line.partition('#')[0].partition(';')[0].split()
        if not fields or fields[0]!='nameserver':continue
        if len(fields)!=2 or '%' in fields[1]:raise ValueError('Invalid nameserver entry')
        address=ipaddress.ip_address(fields[1])
        if address.is_unspecified or address.is_multicast:raise ValueError('Invalid nameserver address')
        address=str(address)
        if address not in addresses:addresses.append(address)
    if not 1<=len(addresses)<=3:raise ValueError('Expected one to three nameservers')
    # Do not expose host search domains or arbitrary resolver options to the jail.
    return (''.join('nameserver '+address+'\n' for address in addresses)+'options timeout:2 attempts:2\n').encode('ascii')


def install_resolver(jail):
    if os.geteuid()!=0:raise ValueError('Resolver installation requires root bootstrap')
    source=Path('/etc/resolv.conf')
    # Container runtimes normally bind-mount this file. It is not a private key
    # and is read only during bootstrap; copying arbitrary /etc files is forbidden.
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError('Unsafe container resolver file')
        content=resolver_config(os.read(fd,16385))
    finally:os.close(fd)
    directory=Path(jail)/'etc'
    directory.mkdir(mode=0o755)
    fd=os.open(directory/'resolv.conf',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    with os.fdopen(fd,'wb') as output:
        os.fchmod(output.fileno(),0o644)
        output.write(content);output.flush();os.fsync(output.fileno())
