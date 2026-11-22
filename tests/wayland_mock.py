"""Private Wayland data-control compositor for the native clipboard tests.

It speaks the wire protocol to the real libwayland client, forwards pipe file
descriptors and keeps synthetic selections in memory. No desktop is accessed.
"""
import array
import collections
import os
import select
import socket
import struct
import threading
import time


def uint(value):
    return struct.pack('=I', value)


def string(value):
    data = value.encode() + b'\0'
    return uint(len(data)) + data + b'\0' * (-len(data) % 4)


def read_string(data, offset):
    size = struct.unpack_from('=I', data, offset)[0]
    return data[offset + 4:offset + 3 + size].decode(), offset + 4 + (size + 3) // 4 * 4


class Client:
    def __init__(self, connection):
        self.socket = connection
        self.buffer = bytearray()
        self.fds = collections.deque()
        self.objects = {1: ('display', {})}
        self.next_offer = 0xff000000

    def event(self, object_id, opcode, payload=b'', fd=None):
        frame = struct.pack('=II', object_id, ((len(payload) + 8) << 16) | opcode) + payload
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))] if fd is not None else []
        count = self.socket.sendmsg([frame], rights)
        if count != len(frame):
            self.socket.sendall(frame[count:])


class Compositor:
    def __init__(self, runtime, protocol='ext', version=None, primary=True):
        self.path = runtime / ('wayland-test-' + str(time.monotonic_ns()))
        self.protocol = protocol
        self.interface = ('ext_data_control_manager_v1' if protocol == 'ext' else 'zwlr_data_control_manager_v1')
        self.version = version or (1 if protocol == 'ext' else 2)
        self.primary = primary and (protocol == 'ext' or self.version >= 2)
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(self.path))
        self.listener.listen(16)
        self.listener.setblocking(False)
        self.clients = []
        self.selections = [None, None]
        self.captured = []
        self.errors = []
        self.relays = []
        self.held_fds = []
        self.stall_reads = False
        self.hide_mime = False
        self.lock = threading.RLock()
        self.running = True
        self.worker = threading.Thread(target=self.serve, daemon=True)
        self.worker.start()

    def close(self):
        self.running = False
        self.worker.join(timeout=3)
        with self.lock:
            for client in list(self.clients):
                self.drop(client)
            self.listener.close()
            for fd in self.held_fds:
                os.close(fd)
        for worker in self.relays:
            worker.join(timeout=3)
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        if self.worker.is_alive() or any(worker.is_alive() for worker in self.relays):
            raise AssertionError('Wayland mock did not terminate')
        if self.errors:
            raise AssertionError('Wayland wire errors: ' + repr(self.errors))

    def serve(self):
        while self.running:
            with self.lock:
                sockets = [self.listener] + [client.socket for client in self.clients]
            ready, _, _ = select.select(sockets, [], [], 0.02)
            for connection in ready:
                with self.lock:
                    if connection is self.listener:
                        accepted, _ = self.listener.accept()
                        accepted.settimeout(0.5)
                        self.clients.append(Client(accepted))
                        continue
                    client = next((item for item in self.clients if item.socket is connection), None)
                    if client is None:
                        continue
                    try:
                        data, ancillary, _, _ = connection.recvmsg(65536, socket.CMSG_SPACE(256))
                        if not data:
                            self.drop(client)
                            continue
                        for level, kind, content in ancillary:
                            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                                descriptors = array.array('i')
                                descriptors.frombytes(content[:len(content) // descriptors.itemsize * descriptors.itemsize])
                                client.fds.extend(descriptors)
                        client.buffer.extend(data)
                        while len(client.buffer) >= 8:
                            object_id, header = struct.unpack_from('=II', client.buffer)
                            size, opcode = header >> 16, header & 0xffff
                            if size < 8 or size % 4:
                                raise AssertionError('invalid Wayland message size')
                            if len(client.buffer) < size:
                                break
                            payload = bytes(client.buffer[8:size])
                            del client.buffer[:size]
                            self.request(client, object_id, opcode, payload)
                    except (BrokenPipeError, ConnectionResetError):
                        self.drop(client)
                    except Exception as error:
                        self.errors.append(repr(error))
                        self.drop(client)

    def drop(self, client):
        if client not in self.clients:
            return
        self.clients.remove(client)
        client.socket.close()
        for fd in client.fds:
            os.close(fd)
        for index, selection in enumerate(self.selections):
            if isinstance(selection, dict) and selection['client'] is client:
                self.set_selection(index, None)

    def announce(self, client, device_id, primary):
        selection = self.selections[primary]
        if selection is None:
            client.event(device_id, 3 if primary else 1, uint(0))
            return
        offer_id = client.next_offer
        client.next_offer += 1
        client.objects[offer_id] = ('offer', {'selection': selection, 'primary': primary})
        client.event(device_id, 0, uint(offer_id))
        types = selection['types'] if isinstance(selection, dict) else ['text/plain;charset=utf-8']
        for mime in ([] if self.hide_mime else types):
            client.event(offer_id, 0, string(mime))
        client.event(device_id, 3 if primary else 1, uint(offer_id))

    def set_selection(self, primary, selection):
        with self.lock:
            previous = self.selections[primary]
            self.selections[primary] = selection
            if isinstance(previous, dict) and previous is not selection and previous['client'] in self.clients:
                try:
                    previous['client'].event(previous['id'], 1)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            for client in list(self.clients):
                for object_id, (kind, _) in list(client.objects.items()):
                    if kind == 'device' and (not primary or self.primary):
                        try:
                            self.announce(client, object_id, primary)
                        except (BrokenPipeError, ConnectionResetError):
                            # A cancelled native owner may have disconnected
                            # already. The server loop will reap its socket.
                            break

    def request(self, client, object_id, opcode, data):
        kind, meta = client.objects[object_id]
        first = struct.unpack_from('=I', data)[0] if len(data) >= 4 else None
        if kind == 'display':
            if opcode == 0:
                client.event(first, 0, uint(1))
                client.event(1, 1, uint(first))
            elif opcode == 1:
                client.objects[first] = ('registry', {})
                client.event(first, 0, uint(1) + string('wl_seat') + uint(1))
                if self.protocol:
                    client.event(first, 0, uint(2) + string(self.interface) + uint(self.version))
            else:
                raise AssertionError(('display', opcode))
        elif kind == 'registry':
            interface, offset = read_string(data, 4)
            version, new_id = struct.unpack_from('=II', data, offset)
            bound = 'seat' if interface == 'wl_seat' else 'manager'
            client.objects[new_id] = (bound, {'version': version})
            if bound == 'seat':
                client.event(new_id, 0, uint(0))
        elif kind == 'manager':
            if opcode == 0:
                client.objects[first] = ('source', {'client': client, 'id': first, 'types': []})
            elif opcode == 1:
                client.objects[first] = ('device', {})
                self.announce(client, first, False)
                if self.primary:
                    self.announce(client, first, True)
            elif opcode != 2:
                raise AssertionError(('manager', opcode))
        elif kind == 'source':
            if opcode == 0:
                mime, _ = read_string(data, 0)
                meta['types'].append(mime)
            elif opcode != 1:
                raise AssertionError(('source', opcode))
        elif kind == 'device':
            if opcode in [0, 2]:
                selection = client.objects[first][1] if first else None
                self.set_selection(opcode == 2, selection)
            elif opcode != 1:
                raise AssertionError(('device', opcode))
        elif kind == 'offer':
            if opcode == 0:
                mime, _ = read_string(data, 0)
                output = client.fds.popleft()
                if self.stall_reads:
                    self.held_fds.append(output)
                    return
                selection = meta['selection']
                source = None
                if isinstance(selection, dict):
                    source, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
                    try:
                        selection['client'].event(selection['id'], 0, string(mime), fd=writer)
                    finally:
                        os.close(writer)
                worker = threading.Thread(target=self.relay,
                    args=(source, output, selection if source is None else None, meta['primary']), daemon=True)
                self.relays.append(worker)
                worker.start()
            elif opcode == 1:
                del client.objects[object_id]
            else:
                raise AssertionError(('offer', opcode))
        else:
            raise AssertionError((kind, opcode))

    def relay(self, source, destination, value, primary):
        pending = bytearray(value or b'')
        observed = bytearray(pending)
        ended = source is None
        deadline = time.monotonic() + 3
        try:
            os.set_blocking(destination, False)
            while self.running and time.monotonic() < deadline:
                if ended and not pending:
                    with self.lock:
                        self.captured.append((primary, bytes(observed)))
                    return
                readers, writers, _ = select.select([source] if not ended else [], [destination] if pending else [], [], 0.02)
                if readers:
                    content = os.read(source, 65536)
                    if content:
                        pending.extend(content)
                        observed.extend(content)
                    else:
                        ended = True
                if writers and pending:
                    count = os.write(destination, pending)
                    del pending[:count]
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            if source is not None:
                os.close(source)
            os.close(destination)
