#!/usr/bin/env python3
"""Writes the small, checked-in seed corpora (fuzz/corpus/<target>/seed-*).

Seeds mirror the unit-test vectors in hyperion-core. Structured targets (`arbitrary` enums)
get a 4-byte zero/selector prefix so the first variant is chosen.
"""
import os
import struct
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "corpus")


def write(target, name, data):
    d = os.path.join(ROOT, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "seed-" + name), "wb") as f:
        f.write(data)


def variant(i, n):
    # arbitrary 1.x picks an enum variant as (u32 * n) >> 32 from the first 4 LE bytes.
    v = (i << 32) // n + 1 if i else 0
    return struct.pack("<I", v)


def u16(n):
    return struct.pack(">H", n)


def client_hello(host, extra_ext=b""):
    exts = b""
    if host is not None:
        name = host.encode()
        entry = b"\x00" + u16(len(name)) + name
        sni = u16(len(entry)) + entry
        exts += u16(0) + u16(len(sni)) + sni
    exts += extra_ext
    body = (
        b"\x03\x03" + bytes(32) + b"\x00" + u16(2) + b"\x13\x01" + b"\x01\x00" + u16(len(exts)) + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + u16(len(hs)) + hs


def pkt(payload):
    return b"%04x" % (len(payload) + 4) + payload


def pg_frame(tag, payload):
    return tag + struct.pack(">I", len(payload) + 4) + payload


def ssh_string(b):
    return struct.pack(">I", len(b)) + b


def agent_frame(t, payload):
    return struct.pack(">I", len(payload) + 1) + bytes([t]) + payload


def main():
    write("sni", "with-sni", client_hello("api.github.com"))
    write("sni", "no-sni", client_hello(None))
    write("sni", "alpn", client_hello("example.com", u16(16) + u16(5) + u16(3) + b"\x02h2"))

    for i, sql in enumerate([
        "SELECT 1",
        "DELETE FROM users",
        "UPDATE t SET a = 1 WHERE id = 2",
        "COPY t FROM STDIN",
        "COPY t TO '/etc/passwd'",
        "BEGIN; DROP TABLE x; COMMIT",
        "/* c */ SELECT $tag$ ; $tag$ -- x\n",
        "EXECUTE p(1)",
        "SELECT E'\\'' , 'a''b'",
        "TRUNCATE a, b CASCADE",
    ]):
        write("pg_sql", str(i), sql.encode())

    startup = b"\x00\x03\x00\x00user\x00hyp_ghost\x00database\x00db\x00\x00"
    write("pg_wire", "startup", struct.pack(">I", len(startup) + 4) + startup)
    write("pg_wire", "query", pg_frame(b"Q", b"SELECT 1\x00") + pg_frame(b"X", b""))
    write("pg_wire", "extended",
          pg_frame(b"P", b"s1\x00COPY t FROM STDIN\x00\x00\x00")
          + pg_frame(b"B", b"p1\x00s1\x00\x00\x00\x00\x00\x00\x00")
          + pg_frame(b"E", b"p1\x00\x00\x00\x00\x00") + pg_frame(b"S", b""))

    for i, cmd in enumerate([
        b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n",
        b"PING\r\n",
        b"*1\r\n$5\r\nMULTI\r\n*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n*1\r\n$4\r\nEXEC\r\n",
        b"*2\r\n$7\r\nFLUSHDB\r\n$5\r\nASYNC\r\n",
        b"*3\r\n$4\r\nAUTH\r\n$4\r\nuser\r\n$2\r\npw\r\n",
        b"*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$1\r\n*\r\n",
        b"set k \"a b\" 'c'\r\n",
    ]):
        write("redis_command", str(i), cmd)

    replies = [
        b"+OK\r\n",
        b"-ERR wrong\r\n",
        b":42\r\n",
        b"$5\r\nhello\r\n",
        b"*2\r\n$1\r\na\r\n*1\r\n:1\r\n",
        b"%1\r\n+k\r\n$1\r\nv\r\n>2\r\n+message\r\n$1\r\nx\r\n",
        b"_\r\n,1.5\r\n#t\r\n(123\r\n=7\r\ntxt:abc\r\n!3\r\nerr\r\n",
    ]
    for i, r in enumerate(replies):
        write("redis_reply", str(i), b"\x00\x00\x00\x00" + r)
        # password "s3cret" then empty user, no cuts, then the stream.
        write("redis_scrubber", str(i),
              b"\x06s3cret" + b"\x00" + b"\x00" + r.replace(b"hello", b"s3cre"))

    z = b"0" * 40
    a = b"a" * 40
    b = b"b" * 40
    cmds = pkt(z + b" " + a + b" refs/heads/main\x00report-status side-band-64k\n") + pkt(
        a + b" " + b + b" refs/heads/dev\n") + b"0000PACK"
    write("git_push", "commands", variant(0, 4) + cmds)
    cert = [
        b"push-cert\x00report-status push-cert=nonce\n",
    ]
    certbody = [
        b"certificate version 0.1\n", b"pusher x 0 +0000\n", b"pushee https://h/r\n",
        b"nonce 1\n", b"\n", a + b" " + b + b" refs/heads/main\n",
        b"-----BEGIN PGP SIGNATURE-----\n", b"x\n", b"-----END PGP SIGNATURE-----\n",
        b"push-cert-end\n",
    ]
    write("git_push", "push-cert", variant(0, 4) + b"".join(pkt(p) for p in cert + certbody) + b"0000")
    write("git_push", "commit", variant(1, 4) + b"\x00" +
          b"tree " + a + b"\nparent " + b + b"\nauthor x <x> 0 +0000\n\nmsg\n")

    key = ssh_string(b"ssh-ed25519") + ssh_string(bytes(32))
    sign_data = (ssh_string(bytes(32)) + b"\x32" + ssh_string(b"git") + ssh_string(b"ssh-connection")
                 + ssh_string(b"publickey") + b"\x01" + ssh_string(b"ssh-ed25519") + ssh_string(key))
    write("ssh_agent_wire", "stream", variant(0, 4) + agent_frame(11, b"")
          + agent_frame(13, ssh_string(key) + ssh_string(sign_data) + struct.pack(">I", 0))
          + agent_frame(27, ssh_string(b"session-bind@openssh.com") + ssh_string(key)
                        + ssh_string(bytes(32)) + ssh_string(b"sig") + b"\x00"))
    write("ssh_agent_wire", "identities", variant(1, 4) + struct.pack(">I", 1) + ssh_string(key)
          + ssh_string(b"comment"))

    write("aws_sigv4", "auth", variant(0, 5) +
          b"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
          b"SignedHeaders=content-type;host;x-amz-date, "
          b"Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7")
    write("aws_sigv4", "query", variant(2, 5) + b"Action=ListUsers&Version=2010-05-08&b=%20&a")
    write("aws_sigv4", "date", variant(4, 5) + b"20150830T123600Z")

    write("aws_classify", "empty", b"")
    write("policy", "toml", variant(0, 2) +
          b'version = 1\n[defaults]\nunmatched_action = "freeze"\n[[rules]]\nid = "gh"\n'
          b'action = "allow"\nhosts = ["api.github.com"]\nmethods = ["GET"]\npaths = ["/repos/**"]\n')


if __name__ == "__main__":
    sys.exit(main())
