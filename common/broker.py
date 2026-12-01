"""Built-in MQTT 3.1.1 broker, used only when Mosquitto is not installed.

    python -m common.broker --port 1883

Supports what the demo needs: CONNECT (with last-will), PUBLISH (QoS 0/1/2 in,
delivered at QoS 0), SUBSCRIBE / UNSUBSCRIBE with + and # wildcards, retained
messages, PING and keep-alive timeouts.  Like the demo's Mosquitto
configuration, it has no passwords and no TLS on purpose.
"""
from __future__ import annotations

import argparse
import asyncio
import struct

CONNECT, CONNACK, PUBLISH, PUBACK, PUBREC, PUBREL, PUBCOMP = 1, 2, 3, 4, 5, 6, 7
SUBSCRIBE, SUBACK, UNSUBSCRIBE, UNSUBACK, PINGREQ, PINGRESP, DISCONNECT = 8, 9, 10, 11, 12, 13, 14


def topic_matches(filt: str, topic: str) -> bool:
    if topic.startswith("$") and filt[:1] in ("+", "#"):
        return False
    f_parts, t_parts = filt.split("/"), topic.split("/")
    for i, part in enumerate(f_parts):
        if part == "#":
            return True
        if i >= len(t_parts) or (part != "+" and part != t_parts[i]):
            return False
    return len(f_parts) == len(t_parts)


def encode_length(n: int) -> bytes:
    out = bytearray()
    while True:
        byte, n = n % 128, n // 128
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def mqtt_str(data: bytes, pos: int) -> tuple[str, int]:
    (length,) = struct.unpack_from("!H", data, pos)
    return data[pos + 2:pos + 2 + length].decode(), pos + 2 + length


def publish_packet(topic: str, payload: bytes, retain: bool) -> bytes:
    t = topic.encode()
    body = struct.pack("!H", len(t)) + t + payload
    return bytes([(PUBLISH << 4) | (1 if retain else 0)]) + encode_length(len(body)) + body


class Client:
    def __init__(self, writer: asyncio.StreamWriter):
        self.writer = writer
        self.client_id = ""
        self.subscriptions: set[str] = set()
        self.will: tuple[str, bytes, bool] | None = None
        self.keepalive = 0

    def send(self, packet: bytes) -> None:
        if not self.writer.is_closing():
            self.writer.write(packet)


class Broker:
    def __init__(self):
        self.clients: dict[str, Client] = {}
        self.retained: dict[str, bytes] = {}

    def route(self, topic: str, payload: bytes, retain: bool) -> None:
        if retain:
            if payload:
                self.retained[topic] = payload
            else:
                self.retained.pop(topic, None)
        packet = publish_packet(topic, payload, False)
        for client in list(self.clients.values()):
            if any(topic_matches(f, topic) for f in client.subscriptions):
                client.send(packet)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client = Client(writer)
        clean_exit = False
        try:
            while True:
                timeout = client.keepalive * 1.5 if client.keepalive else None
                header = await asyncio.wait_for(reader.readexactly(1), timeout)
                length, multiplier = 0, 1
                while True:
                    byte = (await reader.readexactly(1))[0]
                    length += (byte & 0x7F) * multiplier
                    multiplier *= 128
                    if not byte & 0x80:
                        break
                data = await reader.readexactly(length) if length else b""
                kind, flags = header[0] >> 4, header[0] & 0x0F

                if kind == CONNECT:
                    _, pos = mqtt_str(data, 0)
                    connect_flags = data[pos + 1]
                    (client.keepalive,) = struct.unpack_from("!H", data, pos + 2)
                    pos += 4
                    client.client_id, pos = mqtt_str(data, pos)
                    if connect_flags & 0x04:
                        will_topic, pos = mqtt_str(data, pos)
                        (n,) = struct.unpack_from("!H", data, pos)
                        client.will = (will_topic, data[pos + 2:pos + 2 + n], bool(connect_flags & 0x20))
                    if not client.client_id:
                        client.client_id = f"anon-{id(client)}"
                    old = self.clients.get(client.client_id)
                    if old:                                  # same ID connected again: drop the old one
                        old.writer.close()
                    self.clients[client.client_id] = client
                    client.send(bytes([CONNACK << 4, 2, 0, 0]))
                elif kind == PUBLISH:
                    qos = (flags >> 1) & 3
                    topic, pos = mqtt_str(data, 0)
                    if qos:
                        (packet_id,) = struct.unpack_from("!H", data, pos)
                        pos += 2
                        ack = PUBACK if qos == 1 else PUBREC
                        client.send(bytes([ack << 4, 2]) + struct.pack("!H", packet_id))
                    self.route(topic, data[pos:], bool(flags & 1))
                elif kind == PUBREL:
                    client.send(bytes([PUBCOMP << 4, 2]) + data[:2])
                elif kind == SUBSCRIBE:
                    (packet_id,) = struct.unpack_from("!H", data, 0)
                    pos, filters = 2, []
                    while pos < len(data):
                        filt, pos = mqtt_str(data, pos)
                        pos += 1                                # requested QoS (we grant 0)
                        filters.append(filt)
                    client.subscriptions.update(filters)
                    body = struct.pack("!H", packet_id) + bytes(len(filters))
                    client.send(bytes([SUBACK << 4]) + encode_length(len(body)) + body)
                    for topic, payload in list(self.retained.items()):
                        if any(topic_matches(f, topic) for f in filters):
                            client.send(publish_packet(topic, payload, True))
                elif kind == UNSUBSCRIBE:
                    (packet_id,) = struct.unpack_from("!H", data, 0)
                    pos = 2
                    while pos < len(data):
                        filt, pos = mqtt_str(data, pos)
                        client.subscriptions.discard(filt)
                    client.send(bytes([UNSUBACK << 4, 2]) + struct.pack("!H", packet_id))
                elif kind == PINGREQ:
                    client.send(bytes([PINGRESP << 4, 0]))
                elif kind == DISCONNECT:
                    clean_exit = True
                    break
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, struct.error,
                UnicodeDecodeError, IndexError):
            pass
        finally:
            if self.clients.get(client.client_id) is client:
                del self.clients[client.client_id]
                if client.will and not clean_exit:          # unexpected disconnect: publish last will
                    self.route(*client.will)
            writer.close()


async def run(host: str, port: int) -> None:
    broker = Broker()
    server = await asyncio.start_server(broker.handle, host, port)
    print(f"[broker] built-in MQTT broker listening on {host}:{port}", flush=True)
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=1883)
    args = parser.parse_args()
    try:
        asyncio.run(run(args.host, args.port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
