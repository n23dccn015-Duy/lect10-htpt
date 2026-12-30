"""Local TCP Key Server exposing REGISTER, JOIN, LEAVE, PUBLISH, and DEMO_TIME."""
import argparse
import json
import os
import socketserver
import threading
from lkh import LKH


class Hub:
    def __init__(self):
        self.tree = LKH()
        self.clients = {}                 # CLIENT_ID -> ClientHandler
        self.lock = threading.RLock()
        self.demo_time = '10:00'
        self.admin_token = os.environ.get('LAB10_ADMIN_TOKEN', '')

    def send(self, handler, msg):
        handler.send(msg)

    def broadcast(self, msg, recipients):
        # One logical multicast, simulated by sending the same data to
        # each TCP client. Count key blocks separately from TCP writes.
        for member in recipients:
            connection = self.clients.get(member)
            if connection:
                self.send(connection, msg)

    def handle(self, handler, msg):
        action = msg.get('type')
        with self.lock:
            if action == 'DEMO_TIME':
                if not self.admin_token or msg.get('token') != self.admin_token:
                    self.send(handler, {'type': 'DENIED', 'reason': 'Admin token not accepted'})
                elif not isinstance(msg.get('time'), str) or msg['time'] not in ('10:00', '19:00'):
                    self.send(handler, {'type': 'DENIED', 'reason': 'Unsupported demo time'})
                else:
                    self.demo_time = msg['time']
                    print(f'[ABAC_ENGINE] Server demo time set to {self.demo_time}', flush=True)
                    self.send(handler, {'type': 'TIME_UPDATED', 'time': self.demo_time})
                return

            if action == 'REGISTER':
                member = msg.get('member')
                if member not in [f'CLIENT_{i}' for i in range(1, 9)]:
                    self.send(handler, {'type': 'DENIED', 'reason': 'Unregistered demo identity'})
                    return
                if handler.member or member in self.clients:
                    self.send(handler, {'type': 'DENIED', 'reason': 'Duplicate session'})
                    return
                handler.member = member
                self.clients[member] = handler
                if member in self.tree.members:
                    self.send(handler, {'type': 'REGISTERED', 'member': member,
                                        'keys': self.tree.key_path(member), 'epoch': self.tree.epoch})
                else:
                    self.send(handler, {'type': 'WAIT_JOIN', 'member': member})
                return

            member = handler.member
            if not member or self.clients.get(member) is not handler:
                self.send(handler, {'type': 'DENIED', 'reason': 'Register before request'})
                return

            if action == 'JOIN':
                if member in self.tree.members:
                    self.send(handler, {'type': 'DENIED', 'reason': 'Already a member'})
                    return
                old = tuple(self.tree.members)
                blocks = self.tree.join(member)
                print(f'[KEY_SERVER] {member} JOIN: h={self.tree.height}, encrypted blocks={len(blocks)}, TCP recipients={len(old)}.', flush=True)
                for block in blocks:
                    print(f'[KEY_SERVER] JOIN REKEY node={block["node_id"]}, encrypted under old key of node={block["cover_node"]}', flush=True)
                self.broadcast({'type': 'REKEY', 'event': 'JOIN', 'epoch': self.tree.epoch, 'blocks': blocks}, old)
                # New member receives ONLY fresh path keys, not previous root keys.
                self.send(handler, {'type': 'JOINED', 'epoch': self.tree.epoch,
                                    'keys': self.tree.key_path(member)})
                return

            if action == 'LEAVE':
                if member not in self.tree.members:
                    self.send(handler, {'type': 'DENIED', 'reason': 'Not a group member'})
                    return
                blocks = self.tree.leave(member)
                print(f'[KEY_SERVER] {member} LEAVE: h={self.tree.height}, encrypted blocks={len(blocks)} '
                      f'(d*h={2*self.tree.height} upper bound), TCP recipients={len(self.tree.members)}.', flush=True)
                for block in blocks:
                    print(f'[KEY_SERVER] LEAVE REKEY node={block["node_id"]}, encrypted under child={block["cover_node"]}', flush=True)
                # At most d*h blocks. A vacant child needs no replacement key.
                self.broadcast({'type': 'REKEY', 'event': 'LEAVE', 'epoch': self.tree.epoch,
                                'blocks': blocks}, self.tree.members)
                # Revoked client gets NO new encrypted-key blocks.
                self.send(handler, {'type': 'LEFT', 'epoch': self.tree.epoch})
                return

            if action == 'PUBLISH':
                role = 'Publisher' if member == 'CLIENT_1' else 'Viewer'
                permitted = (member in self.tree.members and role == 'Publisher'
                             and '08:00' <= self.demo_time <= '18:00'
                             and msg.get('operation') == 'SEND')
                if not permitted:
                    print(f'[ABAC_ENGINE] DENY member={member} role={role} action={msg.get("operation")} '
                          f'time={self.demo_time}', flush=True)
                    self.send(handler, {'type': 'DENIED', 'reason': 'ABAC policy rejected request'})
                    return
                content = msg.get('message')
                if not isinstance(content, str) or len(content) > 2000:
                    self.send(handler, {'type': 'DENIED', 'reason': 'Invalid message'})
                    return
                envelope = self.tree.encrypt_multicast(member, content)
                print(f'[ABAC_ENGINE] ALLOW member={member} role=Publisher action=SEND time={self.demo_time}', flush=True)
                print(f'[KEY_SERVER] AES-256-GCM multicast at epoch={self.tree.epoch}, '
                      f'delivered to {len(self.tree.members)} members.', flush=True)
                self.broadcast({'type': 'MULTICAST', 'envelope': envelope}, self.tree.members)
                self.send(handler, {'type': 'PUBLISHED', 'epoch': self.tree.epoch})
                return

            self.send(handler, {'type': 'DENIED', 'reason': 'Unsupported operation'})

    def remove(self, handler):
        with self.lock:
            if handler.member and self.clients.get(handler.member) is handler:
                del self.clients[handler.member]


class ClientHandler(socketserver.StreamRequestHandler):
    member = None

    def setup(self):
        super().setup()
        self.send_lock = threading.Lock()
        self.member = None

    def send(self, msg):
        data = (json.dumps(msg, separators=(',', ':')) + '\n').encode('utf-8')
        with self.send_lock:
            try:
                self.wfile.write(data)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

    def handle(self):
        while True:
            try:
                line = self.rfile.readline()
                if not line:
                    break
                if len(line) > 16384:
                    break
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    continue
                self.server.hub.handle(self, msg)
            except (ConnectionResetError, BrokenPipeError, ValueError, OSError):
                break

    def finish(self):
        self.server.hub.remove(self)
        super().finish()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, hub):
        super().__init__(address, ClientHandler)
        self.hub = hub


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=0)
    args = parser.parse_args()
    with Server(('127.0.0.1', args.port), Hub()) as server:
        print(f'READY {server.server_address[1]}', flush=True)
        print('[KEY_SERVER] LKH tree initialized: 8 leaves, 7 initial members, h=3.', flush=True)
        server.serve_forever(poll_interval=0.1)


if __name__ == '__main__':
    main()
