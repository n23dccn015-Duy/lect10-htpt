"""Single-command demo of LKH join/leave, multicast encryption, and ABAC policy."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time

from client import GroupClient, log


def server_logs(proc):
    for line in proc.stdout:
        log(line.rstrip())


def demo_time(port, token, time_value):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall((json.dumps({'type': 'DEMO_TIME', 'token': token, 'time': time_value}) + '\n').encode())
        reply = sock.makefile('rb').readline()
        result = json.loads(reply)
        if result['type'] != 'TIME_UPDATED':
            raise RuntimeError(f'Could not set demo time: {result}')


def main():
    log('=== LAB10: SECURE GROUP MULTICAST & ABAC (LOCAL DEMO) ===')
    token = secrets.token_hex(20)
    env = dict(os.environ, LAB10_ADMIN_TOKEN=token, PYTHONUNBUFFERED='1')
    script = Path(__file__).resolve().parent / 'server.py'
    proc = subprocess.Popen([sys.executable, '-u', str(script)], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)
    clients = []
    try:
        ready = proc.stdout.readline().strip()
        if not ready.startswith('READY '):
            raise RuntimeError(f'Server failed to start: {ready}')
        port = int(ready.partition(' ')[2])
        threading.Thread(target=server_logs, args=(proc,), daemon=True).start()
        for i in range(1, 8):
            clients.append(GroupClient(f'CLIENT_{i}', '127.0.0.1', port))
        c1, c2, c3, c4, c5, c6, c7 = clients
        log('\n[DEMO 1] Old multicast BEFORE a new member joins.')
        result = c1.publish('Thong bao cu - truoc luc CLIENT_8 tham gia')
        if result['type'] != 'PUBLISHED':
            raise RuntimeError('Initial publication failed')
        old_packet = c1.wait_received(1)
        for c in clients:
            c.wait_received(1)

        log('\n[DEMO 2] Client 8 JOIN -> LKH bottom-up rekey (3 levels).')
        c8 = GroupClient('CLIENT_8', '127.0.0.1', port)
        clients.append(c8)
        c8.join()
        for c in clients:
            c.wait_epoch(1)
        log('[SECURITY] New member attempts to read previously recorded multicast:')
        if not c8.attempt_saved_packet(old_packet):
            raise RuntimeError('New member accessed earlier message')

        log('\n[DEMO 3] AES-256-GCM multicast after JOIN.')
        result = c1.publish('Thong bao moi - duoc phep sau khi gia nhap')
        if result['type'] != 'PUBLISHED':
            raise RuntimeError('Post-join publication failed')
        for c in clients:
            c.wait_received(2 if c is not c8 else 1)

        log('\n[DEMO 4] Client 7 LEAVE -> revoke keys and multicast again.')
        c7.leave()
        for c in clients:
            if c is not c7:
                c.wait_epoch(2)
        result = c1.publish('Noi dung bi mat - sau khi CLIENT_7 roi nhom')
        if result['type'] != 'PUBLISHED':
            raise RuntimeError('Post-leave publication failed')
        fresh_packet = c1.wait_received(3)
        for c in clients:
            if c is not c7:
                c.wait_received(2 if c is c8 else 3)
        log('[SECURITY] Departed member attempts to read NEW encrypted multicast:')
        if not c7.attempt_saved_packet(fresh_packet):
            raise RuntimeError('Revoked client accessed future message')

        log('\n[DEMO 5] ABAC: Viewer role cannot publish.')
        denied = c2.publish('Viewer khong duoc gui tin')
        if denied['type'] != 'DENIED':
            raise RuntimeError('ABAC did not block Viewer')
        log('[ABAC_ENGINE] Viewer -> DENIED.')

        log('\n[DEMO 6] ABAC: Publisher blocked outside permitted time.')
        log('[SYSTEM] Setting SERVER-SIDE simulated time to 19:00 for reproducible lab demo.')
        demo_time(port, token, '19:00')
        denied = c1.publish('Publisher gui luc 19:00')
        if denied['type'] != 'DENIED':
            raise RuntimeError('ABAC did not block after-hours request')
        log('[ABAC_ENGINE] Publisher at 19:00 -> DENIED.')

        log('\n[SUMMARY] All required demonstrations completed successfully.')
        log('[NOTE] Local educational simulator: bootstrap TCP is not TLS; simulated server time.')
    finally:
        for c in clients:
            try:
                c.close()
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        log(f'[ERROR] {type(exc).__name__}: {exc}')
        sys.exit(1)
