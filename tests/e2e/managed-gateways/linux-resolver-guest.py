"""Run in a disposable Linux guest: python3 linux-resolver-guest.py /path/to/helper."""
import array
import ctypes
import fcntl
import json
import os
from pathlib import Path
import socket
import struct
import subprocess as sp
import sys
import threading
import time


def run(*args):
    return sp.check_output(args, text=True)


def wait(check):
    deadline = time.monotonic() + 5
    while not check():
        if time.monotonic() > deadline:
            raise TimeoutError(check)
        time.sleep(.02)


def dns(*args):
    return sp.Popen(['dnsmasq', '-d', '--log-queries', '--conf-file=', '--no-hosts', '--no-resolv',
                     '--bind-interfaces', '--cache-size=0', '--user=root', '--group=root',
                     '--pid-file=', *args])


def frame(sock, data):
    sock.sendall(struct.pack('!H', len(data)) + data)


def recv(sock):
    length = sock.recv(2, socket.MSG_WAITALL)
    if not length:
        raise EOFError
    return sock.recv(struct.unpack('!H', length)[0], socket.MSG_WAITALL)


def request(**args):
    sock = socket.socket(socket.AF_UNIX)
    os.seteuid(65534)
    try:
        sock.connect('/run/control.sock')
    finally:
        os.seteuid(0)
    frame(sock, json.dumps(dict(version=2, **args)).encode())
    return sock


def link(num):
    name = f'dc{num:010x}'
    sock = request(managed=True, approval=dict(interface_name=name, assigned_address=f'fd10:{num}::1/128',
                   peer_address=f'fd10:{num}::2/128', mtu=1280, routes=[f'fd20:{num}::/64']))
    assert json.loads(recv(sock))['interface_name'] == name
    return sock, name


def scope(name):
    return dict(project='p', network=name, binding='b-'+name, selector='vpc/'+name,
                authority='gateway.test', interface=name, host='fd53::53', suffix='vpc.test')


def lease(name):
    return request(resolver=dict(scope=scope(name), index=socket.if_nametoindex(name)))


def backend(integrated=False):
    parent, child = socket.socketpair()
    if os.fork() == 0:
        parent.close()
        assert ctypes.CDLL(None).unshare(0x40000000) == 0
        run('ip','link','set','lo','up')
        fd = os.open('/dev/net/tun', os.O_RDWR)
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH', b'remote0',0x1001))
        run('ip','link','set','remote0','mtu','1280','up')
        host, service, client = ('fd33::53','fd00:1:0:1::80','fd00:1::1') if integrated else ('fd53::53','fd20:1::80','fd10:1::1')
        for addr in (host,service):
            run('ip','-6','addr','add',addr+'/128','dev','lo','nodad')
        run('ip','-6','route','add',client+'/128','dev','remote0')
        dns('--listen-address='+host,'--local=/vpc.test/','--address=/vpc.test/'+service)
        server=socket.socket(socket.AF_INET6); server.bind((service,8080)); server.listen()
        child.sendmsg([b'!'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))]); child.close()
        while True:
            conn,_=server.accept(); conn.sendall(b'backend-ok'); conn.close()
    child.close()
    _, ancillary, _, _=parent.recvmsg(1,socket.CMSG_SPACE(4));parent.close()
    return struct.unpack('i',ancillary[0][2])[0]


def bridge(sock, fd):
    def outbound():
        try:
            while True: os.write(fd,recv(sock))
        except (EOFError,OSError): pass
    def inbound():
        try:
            while True:
                packet=os.read(fd,65535)
                if packet[24:40]==socket.inet_pton(socket.AF_INET6,'fd10:1::1') and packet[6] in (6,17): frame(sock,packet)
        except OSError: pass
    for target in (inbound,outbound): threading.Thread(target=target,daemon=True).start()


def main(helper):
    if os.getpid()!=1 or not os.environ.get('CONNECT_TEST_PRIVATE_NETNS'):
        os.execvp('unshare',['unshare','--mount','--net','--pid','--fork','--mount-proc','--propagation','private','env',
                  'CONNECT_TEST_PRIVATE_NETNS=1',sys.executable,__file__,helper,*sys.argv[2:]])
    for path in ('/etc','/run'):
        run('mount','-t','tmpfs','-o','mode=0755','tmpfs',path)
    Path('/etc/passwd').write_text('root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n'); Path('/etc/group').write_text('root:x:0:\nnogroup:x:65534:\n')
    Path('/proc/sys/net/ipv4/ip_unprivileged_port_start').write_text('1024\n')
    Path('/etc/nsswitch.conf').write_text('hosts: dns\n'); Path('/etc/resolv.conf').write_text('nameserver 127.0.0.1\nsearch .\noptions timeout:1 attempts:1\n')
    run('ip','link','set','lo','up')
    run('ip','link','add','control0','type','dummy');run('ip','link','set','control0','up');run('ip','addr','add','192.0.2.100/32','dev','control0')
    config=Path('/run/helper.json');config.write_text(json.dumps(dict(allowed_uid=65534,managed_policy=dict(client_only=True,address_ranges=['fc00::/7'],route_ranges=['fc00::/7'],minimum_route_prefix=16,minimum_mtu=1280,maximum_mtu=1500,interface_prefix='dc',interface_behavior='ephemeral_exclusive',maximum_active_attachments=8,maximum_routes_per_attachment=32,deny_connect_route_overlap=True))))
    config.chmod(0o600); sp.Popen([helper,'--config',config,'--socket','/run/control.sock']); wait(lambda:Path('/run/control.sock').exists())
    fd=backend(); integrated_peer=backend(True) if len(sys.argv)>2 else None
    blue,blue_name=link(1); red,red_name=link(2);bridge(blue,fd)
    directory=Path('/etc/datum-connect/dnsmasq.d');directory.mkdir(parents=True)
    conf=directory/(blue_name+'.conf'); rule='server=/vpc.test/127.0.0.1#953\n'
    conf.write_text('# connect-resolver '+json.dumps(scope(blue_name))+'\n'+rule)
    dns('--port=1053','--listen-address=127.0.0.2','--address=/#/192.0.2.1','--log-queries','--log-facility=/run/public.log')
    front=dns('--listen-address=127.0.0.1','--server=127.0.0.2#1053','--conf-dir='+str(directory))
    def private(works):
        result=sp.run(['getent','ahostsv6','app.vpc.test'],text=True,capture_output=True,timeout=5)
        assert ('fd20:1::80' in result.stdout)==works,(result,works)
    def route():return blue_name in run('ip','-6','route','show','exact','fd53::53/128')
    wait(lambda:'192.0.2.1' in sp.run(['getent','ahostsv4','public.test'],capture_output=True,text=True).stdout); private(False)
    live=lease(blue_name);wait(route);wait(lambda: 'fd20:1::80' in sp.run(['getent','ahostsv6','app.vpc.test'],text=True,capture_output=True).stdout);private(True)
    assert 'fd20:1::80' in sp.check_output(['getent','ahostsv6','tcp.vpc.test'],text=True,env={**os.environ,'RES_OPTIONS':'use-vc timeout:1 attempts:1'})
    with socket.create_connection(('app.vpc.test',8080),2) as app: assert app.recv(16)==b'backend-ok'
    conflict=lease(red_name);wait(lambda:not route()); private(False)
    conflict.close();wait(route);wait(lambda: 'fd20:1::80' in sp.run(['getent','ahostsv6','app.vpc.test'],text=True,capture_output=True).stdout);private(True)
    live.close();wait(lambda:not route());private(False)
    assert blue_name in run('ip','-6','route','show','fd20:1::/64')
    live=lease(blue_name);wait(route);blue.shutdown(socket.SHUT_RDWR);blue.close();wait(lambda:not route());private(False);live.close()
    assert red_name in run('ip','-6','route','show','fd20:2::/64');red.close()
    log=Path('/run/public.log').read_text(); assert 'public.test' in log and 'vpc.test' not in log,log
    print('PASS: normal DNS, backend TCP, ambiguity, withdrawal, reconnect, leave, unrelated route and no private query on public upstream')
    if len(sys.argv)>2:
        front.terminate();front.wait();conf.unlink();name='dc0000000003'
        intent=dict(project='project',network='network-1',binding='binding-1',selector='internal/vpc-1',authority='127.0.0.1:14444',interface=name,host='fd33::53',suffix='vpc.test')
        (directory/(name+'.conf')).write_text('# connect-resolver '+json.dumps(intent)+'\n'+rule)
        dns('--listen-address=127.0.0.1','--server=127.0.0.2#1053','--conf-dir='+str(directory))
        peer=integrated_peer;rundir=Path('/run/bridge');rundir.mkdir();os.chown(rundir,65534,65534)
        wire=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM);wire.bind('/run/bridge/gateway');os.chmod('/run/bridge/gateway',0o666)
        def send():
            while True:
                packet=os.read(peer,65535)
                if packet[24:40]==socket.inet_pton(socket.AF_INET6,'fd00:1::1') and packet[6] in (6,17):
                    try:wire.sendto(packet,'/run/bridge/client')
                    except (ConnectionRefusedError,FileNotFoundError):continue
        def receive():
            while True:os.write(peer,wire.recv(65535))
        for target in (send,receive):threading.Thread(target=target,daemon=True).start()
        command = ['setpriv','--reuid=65534','--regid=65534','--clear-groups',sys.argv[2],'linux_guest_managed_activation','--ignored']
        listed = sp.check_output([*command, '--list'], text=True)
        if sum(line.endswith('::linux_guest_managed_activation: test') for line in listed.splitlines()) != 1:
            raise RuntimeError('expected exactly one ignored Linux daemon activation test')
        for _ in range(2):
            sp.run([*command, '--nocapture'],check=True,timeout=30)
            wait(lambda:not run('ip','-6','route','show','exact','fd33::53/128'))
            result = sp.run(['getent','ahostsv6','app.vpc.test'],capture_output=True,timeout=5)
            assert result.returncode != 0 and not result.stdout, result
            assert 'vpc.test' not in Path('/run/public.log').read_text()
            (rundir/'client').unlink(missing_ok=True)


if __name__=='__main__': main(os.path.abspath(sys.argv[1]))
