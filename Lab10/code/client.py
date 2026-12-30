"""Independent client socket + listener thread; each client keeps its own LKH keys."""
import json
import queue
import socket
import threading
import time
import sys
from cryptography.exceptions import InvalidTag
from lkh import unb64, decrypt, decode_multicast

_PRINT_LOCK = threading.Lock()

def log(message):
    with _PRINT_LOCK:
        sys.stdout.write(str(message) + "\n")
        sys.stdout.flush()

class GroupClient:
    def __init__(self, member, host, port):
        self.member = member
        self.sock = socket.create_connection((host, port), timeout=5)
        self.sock.settimeout(None)
        self.reader = self.sock.makefile('rb')
        self.send_lock = threading.Lock()
        self.state_lock = threading.RLock()
        self.keys = {}
        self.epoch = -1
        self.membership = False
        self.received = []
        self.queue = queue.Queue()
        self.listener = threading.Thread(target=self._listen, daemon=True)
        self.listener.start()
        self.send({'type': 'REGISTER', 'member': member})
        first = self.await_type('REGISTERED', 'WAIT_JOIN')
        if first['type'] == 'REGISTERED':
            with self.state_lock:
                self._set_keys(first['keys'], first['epoch'])
                self.membership = True
        log(f'[{member}] TCP connection opened, membership={self.membership}.')

    def _set_keys(self, obj, epoch):
        self.keys = {int(i): unb64(v) for i, v in obj.items()}
        self.epoch = epoch

    def _listen(self):
        try:
            for line in self.reader:
                msg = json.loads(line)
                typ = msg.get('type')
                with self.state_lock:
                    if typ == 'REKEY':
                        applied = []
                        for block in msg['blocks']:
                            cover = block['cover_node']
                            parent = block['node_id']
                            key = self.keys.get(cover)
                            if key is None:
                                continue
                            aad = f'{msg["event"]}|{msg["epoch"]}|{parent}|{cover}'
                            try:
                                new_key = decrypt(key, block, aad)
                            except Exception:
                                continue
                            self.keys[parent] = new_key
                            applied.append(parent)
                        self.epoch = msg['epoch']
                        log(f'[{self.member}] REKEY {msg["event"]}: updated path nodes {applied}, '
                              f'epoch={self.epoch}.')
                    elif typ == 'MULTICAST':
                        packet = msg['envelope']
                        try:
                            text = decode_multicast(self.keys[1], packet)
                            self.received.append((packet, text))
                            log(f'[{self.member}] AES-GCM DECRYPT OK: "{text}".')
                        except Exception:
                            log(f'[{self.member}] AES-GCM DECRYPT FAILED.')
                self.queue.put(msg)
        except (OSError, ValueError):
            pass

    def send(self, msg):
        with self.send_lock:
            self.sock.sendall((json.dumps(msg, separators=(',', ':')) + '\n').encode('utf-8'))

    def await_type(self, *types, timeout=5):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f'{self.member}: timed out waiting for {types}')
            msg = self.queue.get(timeout=remaining)
            if msg.get('type') == 'DENIED':
                return msg
            if msg.get('type') in types:
                return msg

    def wait_epoch(self, epoch, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.state_lock:
                if self.epoch >= epoch:
                    return
            time.sleep(0.02)
        raise TimeoutError(f'{self.member} did not receive epoch {epoch}')

    def wait_received(self, number, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.state_lock:
                if len(self.received) >= number:
                    return self.received[-1][0]
            time.sleep(0.02)
        raise TimeoutError(f'{self.member} missed multicast')

    def join(self):
        self.send({'type': 'JOIN'})
        msg = self.await_type('JOINED')
        if msg['type'] != 'JOINED':
            raise RuntimeError(f'JOIN rejected: {msg}')
        with self.state_lock:
            self._set_keys(msg['keys'], msg['epoch'])
            self.membership = True
        log(f'[{self.member}] JOIN success. Fresh keys loaded, epoch={self.epoch}.')

    def leave(self):
        self.send({'type': 'LEAVE'})
        msg = self.await_type('LEFT')
        if msg['type'] != 'LEFT':
            raise RuntimeError(f'LEAVE rejected: {msg}')
        with self.state_lock:
            self.membership = False
        log(f'[{self.member}] LEAVE confirmed. Old group keys retained only for demonstration.')

    def publish(self, content):
        self.send({'type': 'PUBLISH', 'operation': 'SEND', 'message': content})
        return self.await_type('PUBLISHED')

    def attempt_saved_packet(self, packet):
        with self.state_lock:
            root = self.keys[1]
            try:
                decoded = decode_multicast(root, packet)
                log(f'[{self.member}] SECURITY VIOLATION: decrypt succeeded: {decoded}')
                return False
            except InvalidTag:
                log(f'[{self.member}] AES-GCM tag rejected: cannot decrypt ciphertext from epoch '
                      f'{packet["epoch"]}.')
                return True

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.join(timeout=1)
        self.reader.close()
        self.sock.close()
