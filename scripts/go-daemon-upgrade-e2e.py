#!/usr/bin/env python3
"""Process check of the Go daemon taking over a Rust daemon's state directory.

It lays out a state directory as the Rust daemon leaves it, starts the Go
daemon with the arguments the plugin's service definition passes, and checks
through the local API that the project, its Connector and its joined networks
were carried over, that the setup token still works, and that nothing the
Rust daemon owns was changed. It then restarts the daemon to check the import
is not repeated, and starts it with the --credentials-file flag a headless
Rust service passes, to check the daemon takes the flag, uses the file at
up, and keeps its secret out of the answer and the log.

No control plane is needed or contacted: the saved API endpoint is a closed
local port, so networks stay in a retry state. This does not test the
network helper, a gateway or a tunnel.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
RUST_STATE = ROOT / 'connect-daemon' / 'internal' / 'daemon' / 'testdata' / 'rust-state.json'
PROJECT = 'proj'


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(data)
    path.chmod(0o600)


def rust_state_dir(root, api_port):
    """A state directory as the Rust daemon leaves it. Returns its files."""
    helper = root / 'bin' / 'datumctl'
    helper.parent.mkdir(mode=0o700)
    helper.write_text('#!/bin/sh\necho "fake datumctl: no login" >&2\nexit 1\n')
    helper.chmod(0o700)
    files = {
        'daemon/state.json': RUST_STATE.read_bytes(),
        f'daemon/projects/{PROJECT}/credentials.json': json.dumps({
            'type': 'datumctl_session', 'project_id': PROJECT,
            'api_endpoint': f'http://127.0.0.1:{api_port}',
            'helper_path': str(helper), 'session': 'me@example.com',
        }).encode(),
        f'daemon/projects/{PROJECT}/connector.key': bytes(range(32)),
        'daemon_auth/setup.token': b'setupid.setupsecret\n',
    }
    for name, data in files.items():
        write_private(root / 'state' / name, data)
    (root / 'state').chmod(0o700)
    return files


def request(port, path, token=None, body=None):
    headers = {'Authorization': f'Bearer {token}'} if token else {}
    data = None
    if body is not None:
        headers['Content-Type'] = 'application/json'
        data = json.dumps(body).encode()
    req = urllib.request.Request(f'http://127.0.0.1:{port}{path}', headers=headers, data=data)
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def start(daemon, state, port, extra=()):
    log = state / 'daemon.log'
    # The arguments the plugin's service definition passes.
    proc = subprocess.Popen([str(daemon), '--repo', str(state), '--port', str(port), '--log-file', str(log), *extra],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f'daemon exited with {proc.returncode}:\n{log.read_text() if log.exists() else ""}')
        try:
            if request(port, '/v1/health')['status'] == 'ok':
                return proc
        except (urllib.error.URLError, ConnectionError, OSError):
            pass
        time.sleep(0.1)
    proc.kill()
    raise AssertionError('daemon did not become healthy')


def stop(proc):
    proc.send_signal(signal.SIGTERM)
    if proc.wait(timeout=20) != 0:
        raise AssertionError(f'daemon stopped with {proc.returncode}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--daemon', required=True, type=Path, help='the Go datum-connectd')
    args = parser.parse_args()
    daemon = args.daemon.resolve()

    version = subprocess.run([str(daemon), '--version'], capture_output=True, text=True, check=True).stdout.strip()
    assert version.startswith('datum-connectd v'), version
    print(f'PASS --version prints {version!r}, the form the plugin parses', flush=True)

    with tempfile.TemporaryDirectory(prefix='go-daemon-upgrade-') as tmp:
        root = Path(tmp)
        files = rust_state_dir(root, free_port())
        state = root / 'state'
        port = free_port()

        proc = start(daemon, state, port)
        try:
            status = request(port, f'/v1/status?project={PROJECT}', 'setupid.setupsecret')
            assert status['desired_up'] and status['running'], status
            assert status['connector']['name'] == 'laptop', status['connector']
            assert status['authentication'] == {'kind': 'oidc', 'session': 'me@example.com'}, status['authentication']
            networks = sorted(n['network'] for n in status['networks'])
            assert networks == ['net-a', 'net-c'], networks
            assert all(n['desired_attached'] for n in status['networks']), status['networks']
            print('PASS the Rust project, Connector, login and joined networks carried over', flush=True)
            print('PASS the Rust setup token authenticates', flush=True)
            headless = request(port, '/v1/status?project=headless', 'setupid.setupsecret')
            assert headless['desired_up'] and not headless['running'] and headless['last_error'], headless
            print('PASS a project with credentials the Go daemon cannot use reports why it is down', flush=True)
        finally:
            stop(proc)

        for name, data in files.items():
            assert (state / name).read_bytes() == data, f'{name} was changed'
        assert (state / 'daemon' / 'connectd.json').is_file()
        assert (state / 'daemon' / 'rust-import.json').is_file()
        print('PASS nothing the Rust daemon owns was changed', flush=True)

        log = state / 'daemon.log'
        imports = log.read_text().count("imported the Rust daemon's state")
        proc = start(daemon, state, port)
        stop(proc)
        assert log.read_text().count("imported the Rust daemon's state") == imports == 1
        print('PASS a restart does not import again', flush=True)

        refused = subprocess.run([str(daemon), '--repo', str(state), '--port', str(free_port()),
                                  '--credentials-file', 'credentials.json'],
                                 capture_output=True, text=True, timeout=20)
        assert refused.returncode == 2, refused
        print('PASS the daemon refuses a relative --credentials-file', flush=True)

        # A headless Rust service passes --credentials-file. The token
        # endpoint is a closed local port, so up reaches it and fails.
        secret = 'secret-refresh-e2e'
        credentials = root / 'credentials.json'
        write_private(credentials, json.dumps({
            'type': 'connector', 'project_id': 'headless', 'api_endpoint': f'http://127.0.0.1:{free_port()}',
            'token_uri': f'http://127.0.0.1:{free_port()}/token', 'client_id': 'client', 'refresh_token': secret,
        }).encode())
        proc = start(daemon, state, port, ['--credentials-file', str(credentials)])
        try:
            try:
                request(port, '/v1/up', 'setupid.setupsecret', {'project': 'headless'})
                raise AssertionError('up reached no token endpoint and still succeeded')
            except urllib.error.HTTPError as error:
                answer = error.read().decode()
            assert 'token endpoint' in answer and secret not in answer, answer
            headless = request(port, '/v1/status?project=headless', 'setupid.setupsecret')
            assert headless['last_error_stage'] == 'credentials' and secret not in json.dumps(headless), headless
        finally:
            stop(proc)
        assert secret not in log.read_text(), 'the log carries the credential'
        saved = (state / 'daemon' / 'connectd.json').read_text()
        assert secret not in saved, 'the state carries the credential'
        print('PASS the daemon takes --credentials-file, uses the file at up, and keeps its secret out', flush=True)


if __name__ == '__main__':
    main()
