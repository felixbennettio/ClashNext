"""Configure the independent upstream process over its private Unix socket."""
import base64
import pathlib
import runpy
import socket
import subprocess
import sys
import time

OPTIONS = dict(jc=3, jmin=25, jmax=70, s1=15, s2=20, h1=101, h2=102, h3=103, h4=104)


def rpc(request):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect('/var/run/amneziawg/cnawg.sock')
        sock.sendall(request.encode('ascii') + b'\n\n')
        fields = {}
        with sock.makefile('rb') as reader:
            for _ in range(128):
                line = reader.readline(1024)
                if line == b'\n':
                    assert fields.get(b'errno') == b'0', 'AmneziaWG rejected configuration'
                    return fields
                key, value = line.rstrip(b'\n').split(b'=', 1)
                fields[key] = value
        raise RuntimeError('incomplete AmneziaWG response')


def main():
    stage, folder, cn = sys.argv[1:]
    fixture = pathlib.Path(folder)
    if stage == 'configure':
        for _ in range(100):
            try:
                rpc('get=1')
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.1)
        server = subprocess.check_output(['wg', 'genkey'])
        public = subprocess.check_output(['wg', 'pubkey'], input=server)
        (fixture / 'server.pub').write_bytes(public)
        client = subprocess.check_output(['wg', 'pubkey'], input=(fixture / 'client.key').read_bytes())
        settings = ['set=1', 'private_key=' + base64.b64decode(server).hex(), 'listen_port=51820',
                    *(f'{k}={v}' for k, v in OPTIONS.items()),
                    'public_key=' + base64.b64decode(client).hex(), 'allowed_ip=10.90.0.2/32']
        rpc('\n'.join(settings))
    elif stage in ('exchange', 'reject'):
        wg = runpy.run_path(str(pathlib.Path(__file__).with_name('wg_proxy.py')))
        wrong_header = stage == 'reject'
        options = dict(OPTIONS, h1=999) if wrong_header else OPTIONS
        wg['verify'](cn, fixture, target_host='127.0.0.2', awg=options, expect_rejection=wrong_header)
    elif stage == 'verify-rejection':
        fields = rpc('get=1')
        assert int(fields[b'last_handshake_time_sec']) == int(fields[b'rx_bytes']) == 0
        print('AmneziaWG rejected wrong H1 before handshake and target delivery', flush=True)
    elif stage == 'verify':
        fields = rpc('get=1')
        assert all(int(fields[k]) > 0 for k in (b'last_handshake_time_sec', b'rx_bytes', b'tx_bytes'))
        print('Independent AmneziaWG peer confirmed handshake and bidirectional transfer', flush=True)
    else:
        raise ValueError('unknown fixture stage')


if __name__ == '__main__':
    main()
