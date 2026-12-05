"""Apply fixed WireGuard commands only during private-container root bootstrap."""
from contextlib import contextmanager, suppress
import os
import subprocess
import json
import ipaddress
from pathlib import Path
import sys

from .native_transport import canonical_network
from .native_bootstrap import stage_identity
from .network import CONFIG_PATH, INTERFACE, wireguard_plan, validate_network
from .resolver import resolver_config


def _read_command(argv):
    result=subprocess.run(argv,check=True,timeout=10,close_fds=True,
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C'})
    if len(result.stdout)>1024*1024:raise ValueError('Network inventory is too large')
    return json.loads(result.stdout)


def occupied_networks(config):
    """Protect host services before any route or firewall mutation.

    Includes local/connected and policy-table routes, default gateways, DNS,
    HA service addresses, and the external endpoint. Failure is closed.
    """
    networks=['172.30.32.0/23']  # Supervisor's documented service network.
    for row in _read_command(['/sbin/ip','-j','address','show']):
        for address in row.get('addr_info',[]):
            networks.append(str(ipaddress.ip_interface(str(address['local'])+'/'+str(address['prefixlen'])).network))
    for row in _read_command(['/sbin/ip','-j','route','show','table','all']):
        if row.get('dst') not in (None,'default'):networks.append(row['dst'])
        if row.get('gateway'):networks.append(row['gateway'])
        for hop in row.get('nexthops',[]):
            if hop.get('gateway'):networks.append(hop['gateway'])
    with Path('/etc/resolv.conf').open('rb') as stream:
        dns=resolver_config(stream.read(16385)).decode('ascii')
    networks += [line.split()[1] for line in dns.splitlines() if line.startswith('nameserver ')]
    if config['role']=='client':
        # Isolated subprocess gives libc DNS a hard timeout and inherits no token.
        addresses=_read_command([sys.executable,'-I','-c',
            'import socket,json,sys;print(json.dumps(sorted({x[4][0] for x in socket.getaddrinfo(sys.argv[1],None,type=socket.SOCK_DGRAM)})))',
            config['server_host']])
        if not addresses:raise ValueError('Endpoint did not resolve')
        networks.extend(str(ipaddress.ip_address(a)) for a in addresses)
    return networks


class NetworkBootstrapError(RuntimeError):
    """Fixed safe message, never upstream stderr or configuration contents."""


def _execute(command):
    binaries = {'ip': '/sbin/ip', 'wg': '/usr/bin/wg',
                'iptables': '/usr/sbin/iptables', 'ip6tables': '/usr/sbin/ip6tables'}
    subprocess.run([binaries[command[0]], *command[1:]], shell=False, check=True,
                   timeout=15, close_fds=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'})


@contextmanager
def _secret(config):
    # Bounded RAM rather than the container's writable SSD layer. An existing
    # path is never opened, followed or overwritten, even after a failed start.
    stage_identity()
    fd = os.open(CONFIG_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(config.encode('ascii'))
            stream.flush()
            os.fsync(stream.fileno())
        yield
    finally:
        os.unlink(CONFIG_PATH)


def bootstrap_network(config, *, private_key=None, peers=None):
    canonical_network(config)
    if config['mode'] == 'direct':
        if private_key is not None or peers:
            raise ValueError('WireGuard keys do not belong to direct mode')
        return config
    plan = wireguard_plan(config, private_key, [] if peers is None else peers)
    if os.getpid() != 1 or os.geteuid() != 0:
        raise NetworkBootstrapError('WireGuard requires private-container root bootstrap')
    try:
        options={key:config[key] for key in ('mode','server_host','port','subnet','mtu','keepalive')}
        if config['role']=='client':options['client_address']=config['address']
        validate_network(options,config['role'],occupied_networks=occupied_networks(config))
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        raise NetworkBootstrapError('WireGuard overlaps a protected network or network inventory is unavailable') from None
    created = False
    try:
        with _secret(plan.config):
            for command in plan.commands:
                _execute(command)
                if command[:3] == ('ip', 'link', 'add'):
                    created = True
    except (OSError, subprocess.SubprocessError):
        if created:
            with suppress(OSError, subprocess.SubprocessError):
                _execute(('ip', 'link', 'delete', 'dev', INTERFACE))
        # Caller must abort this namespace; never run transport or fall back.
        raise NetworkBootstrapError('WireGuard setup failed; transfer remains disabled') from None
    return config
