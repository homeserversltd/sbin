"""Restore the Sway seat's keyboard when an input device leaves."""

import json
import os
import re
import socket
import struct

MAGIC = b"i3-ipc"
HEADER = struct.Struct("=6sII")
RUN_COMMAND, SUBSCRIBE, GET_INPUTS = 0, 2, 100
INPUT_EVENT = 0x80000015


def receive(stream):
    header = stream.read(HEADER.size)
    if len(header) != HEADER.size:
        raise EOFError
    magic, size, kind = HEADER.unpack(header)
    if magic != MAGIC or size > 16 * 1024 * 1024:
        raise ValueError("invalid Sway IPC frame")
    payload = stream.read(size)
    if len(payload) != size:
        raise EOFError
    return kind, json.loads(payload)


def request(sock, stream, kind, payload=b""):
    sock.sendall(HEADER.pack(MAGIC, len(payload), kind) + payload)
    reply, data = receive(stream)
    if reply != kind:
        raise ValueError("unexpected Sway IPC reply")
    return data


def keyboard_removed(kind, event):
    return (kind == INPUT_EVENT and event["change"] == "removed"
            and event["input"]["type"] == "keyboard")


def input_selector(identifier):
    # Sway identifiers have a numeric vendor:product prefix, never a wildcard.
    if not re.fullmatch(r"[0-9]+:[0-9]+:[^\x00\r\n]*", identifier):
        return None
    # Sway's runtime parser keeps literal backslashes, so an odd trailing
    # run would escape the closing quote (or the space before the next word).
    if (len(identifier) - len(identifier.rstrip("\\"))) % 2:
        return None
    parts = ['"']
    backslashes = 0
    for char in identifier:
        if char == '"' and backslashes % 2 == 0:
            parts.append('"\'"\'"')  # Put an unescaped double quote in single quotes.
        elif char == "$" and backslashes != 1:
            parts.append("$$")  # Sway expands dollars unless preceded by one backslash.
        else:
            parts.append(char)
        backslashes = backslashes + 1 if char == "\\" else 0
    return "".join(parts) + '"'


def restore_keyboards(sock, stream):
    for device in request(sock, stream, GET_INPUTS):
        if device["type"] != "keyboard":
            continue
        selector = input_selector(device["identifier"])
        delay = device["repeat_delay"]
        if selector is not None and type(delay) is int and delay >= 0:
            command = f"input {selector} repeat_delay {delay}".encode()
            request(sock, stream, RUN_COMMAND, command)


def main():
    path = os.environ.get("SWAYSOCK")
    if not path:
        return
    # Keep synchronous replies off the subscription so no event is consumed as a reply.
    try:
        with socket.socket(socket.AF_UNIX) as events, socket.socket(socket.AF_UNIX) as commands:
            events.connect(path)
            commands.connect(path)
            with events.makefile("rb") as stream, commands.makefile("rb") as replies:
                if not request(events, stream, SUBSCRIBE, b'["input"]')["success"]:
                    return
                while True:
                    if keyboard_removed(*receive(stream)):
                        restore_keyboards(commands, replies)
    except (EOFError, OSError, ValueError):
        return


if __name__ == "__main__":
    main()
