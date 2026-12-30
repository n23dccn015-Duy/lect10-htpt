"""Binary LKH key tree for a small, local teaching demo.

All encryption here uses AES-256-GCM. Tree keys are never printed.
One server owns the tree; a client holds only the keys on its leaf-to-root path.
"""
import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64(data):
    return base64.b64encode(data).decode('ascii')


def unb64(value):
    return base64.b64decode(value, validate=True)


def encrypt(key, raw, aad):
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, raw, aad.encode('utf-8'))
    return {'nonce': b64(nonce), 'ciphertext': b64(ct)}


def decrypt(key, box, aad):
    return AESGCM(key).decrypt(unb64(box['nonce']), unb64(box['ciphertext']), aad.encode('utf-8'))


class LKH:
    """Fixed 8-leaf LKH tree: seven initial members, one vacant leaf for join."""

    def __init__(self):
        self.n_leaves = 8
        self.height = 3
        self.epoch = 0
        self.keys = {n: os.urandom(32) for n in range(1, 16)}
        self.members = {f'CLIENT_{i}': 7 + i for i in range(1, 8)}  # leaf 8..14
        self.vacant = [15]
        self.active = [0] * (2 * self.n_leaves)
        for leaf in self.members.values():
            self._update_counts(leaf, 1)

    def path(self, leaf):
        result = []
        while leaf >= 1:
            result.append(leaf)
            leaf //= 2
        return result

    def key_path(self, member):
        return {str(node): b64(self.keys[node]) for node in self.path(self.members[member])}

    def _update_counts(self, leaf, delta):
        # Only the ancestors of the changing leaf need new subtree counts.
        for node in self.path(leaf):
            self.active[node] += delta

    def has_active_child(self, child):
        return self.active[child] > 0

    def _rekey_ancestors(self, leaf, event):
        """JOIN uses the previous key at each level (lecture 10, slide 12).
        LEAVE uses only nonempty children, bottom-up. The departing member
        cannot use a previously held ancestor key to unlock a new one.
        """
        self.epoch += 1
        out = []
        parent = leaf // 2
        while parent:
            new_key = os.urandom(32)
            if event == 'JOIN':
                # The newcomer gets a separate, fresh path. Only previous
                # members of this subtree know the old key of its root.
                covers = (parent,) if self.active[parent] > 1 else ()
            else:
                covers = [c for c in (2 * parent, 2 * parent + 1)
                          if self.has_active_child(c)]
            for cover in covers:
                aad = f'{event}|{self.epoch}|{parent}|{cover}'
                box = encrypt(self.keys[cover], new_key, aad)
                out.append({'node_id': parent, 'cover_node': cover, **box})
            self.keys[parent] = new_key
            parent //= 2
        return out

    def join(self, member):
        if member in self.members:
            raise ValueError('Member already exists')
        if not self.vacant:
            raise ValueError('Demo group is full (8 leaves)')
        vacant = self.vacant.pop()
        self.keys[vacant] = os.urandom(32)
        self.members[member] = vacant
        self._update_counts(vacant, 1)
        blocks = self._rekey_ancestors(vacant, 'JOIN')
        return blocks

    def leave(self, member):
        if member not in self.members:
            raise ValueError('Unknown member')
        leaf = self.members.pop(member)
        self.vacant.append(leaf)
        self._update_counts(leaf, -1)
        blocks = self._rekey_ancestors(leaf, 'LEAVE')
        return blocks

    def encrypt_multicast(self, sender, message):
        aad = f'MULTICAST|{self.epoch}|{sender}'
        box = encrypt(self.keys[1], message.encode('utf-8'), aad)
        return {'epoch': self.epoch, 'sender': sender, **box}


def decode_multicast(root_key, envelope):
    aad = f'MULTICAST|{envelope["epoch"]}|{envelope["sender"]}'
    return decrypt(root_key, envelope, aad).decode('utf-8')
