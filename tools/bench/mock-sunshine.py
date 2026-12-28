#!/usr/bin/env python3
"""mock-sunshine.py - mock of Sunshine's pairing legs for the bench player's offline acceptance test.

Serves on 127.0.0.1 (default):
  :47989  plain HTTP  /serverinfo, /pair getservercert|clientchallenge|serverchallengeresp|
                        clientpairingsecret
  :47984  HTTPS mTLS  /pair phrase=pairchallenge  (the same cert the getservercert leg handed
                        out as plaincert is the one the bench pins; the bench's client cert is
                        verified against bench-cert.pem as the trust anchor)

Behaviours replayed on purpose (the ones the live Sunshine run exposed):
  * getservercert BLOCKS --delay seconds (default 3) mimicking the human typing the PIN - the
    bench must just wait: nothing may abort or poll-race it.
  * the clientchallenge response is followed by a Beast-style hard RST close (SO_LINGER 0) -
    a client that waits for EOF and treats the reset as fatal dies silently; the bench must
    take the complete response it already received.
  * /serverinfo carries a deliberately STALE <paired>0</paired> - a previous half-finished run
    on Sunshine must not stop a fresh pairing.

Real crypto (Pairing.c semantics), so the bench's own verification must pass:
  aesKey = SHA256(salt || PIN)[:16]  (PIN known to the mock via --pin / MO_BENCH_PIN - in the
  real flow it is typed into the UI out-of-band; the wire never carries it)
  challengeresponse      = ECB(aesKey, SHA256(cliChal||srvCertSig||srvSecret) || srvChal)
  serverchallengeresp    = ECB(aesKey, SHA256(srvChal||cliCertSig||cliSecret))
  pairingsecret          = srvSecret || RSA-SHA256(srvSecret)
  clientpairingsecret    = cliSecret || RSA-SHA256(cliSecret)   <- mock verifies the signature
                                                                 and the mutual hash

The mock asserts the FULL leg ORDER:
  serverinfo -> getservercert -> clientchallenge -> serverchallengeresp ->
  clientpairingsecret -> pairchallenge
Exit 0 only if all six arrived, in order, with every crypto check holding.
Exit 2 = out-of-order / bad crypto / unexpected request, 3 = timeout.
Runner: tools/bench/mock-pairing-test.sh
"""

import argparse
import datetime
import hashlib
import http.server
import os
import socket
import socketserver
import ssl
import struct
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

T0 = time.monotonic()

EXPECTED = ["serverinfo", "getservercert", "clientchallenge",
            "serverchallengeresp", "clientpairingsecret", "pairchallenge"]


class Fail(Exception):
    pass


def log(msg):
    print(f"[mock] t+{time.monotonic() - T0:6.2f}s {msg}", flush=True)


class S:
    pin = b"123456"
    delay = 3.0
    seq = []
    aeskey = None
    server_key = None
    server_cert_pem = None
    server_cert_sig = None
    server_challenge = None
    server_secret = None
    client_cert_pem = None
    client_pubkey = None
    client_cert_sig = None
    client_challenge = None
    client_hash = None


def aes_enc(key, data):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(data) + e.finalize()


def aes_dec(key, data):
    e = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return e.update(data) + e.finalize()


def make_server_identity():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "MockSunshine")])
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder()
         .subject_name(name).issuer_name(name)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                      key_encipherment=False, data_encipherment=False,
                                      key_agreement=False, key_cert_sign=True, crl_sign=True,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectAlternativeName([x509.IPAddress(
             __import__("ipaddress").ip_address("127.0.0.1"))]), critical=False))
    if hasattr(b, "not_valid_before_utc"):
        b = (b.not_valid_before_utc(now - datetime.timedelta(days=2))
             .not_valid_after_utc(now + datetime.timedelta(days=3650)))
    else:
        naive = now.replace(tzinfo=None)
        b = (b.not_valid_before(naive - datetime.timedelta(days=2))
             .not_valid_after(naive + datetime.timedelta(days=3650)))
    cert = b.sign(key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()).decode()
    return key, cert, cert_pem, key_pem


def check_order(leg):
    if leg not in EXPECTED:
        raise Fail(f"unexpected request '{leg}'")
    idx = len(S.seq)
    if leg != EXPECTED[idx]:
        raise Fail(f"OUT OF ORDER: got '{leg}', expected '{EXPECTED[idx]}' (so far: {S.seq})")
    S.seq.append(leg)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):        # silence the default request log
        pass

    def send_xml(self, body, rst_after=False):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()
        if rst_after:
            time.sleep(0.15)                  # let the response cross the wire, THEN abort the
            try:                              # connection like Beast does when it is done
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                           struct.pack("ii", 1, 0))
            except OSError:
                pass
        self.close_connection = True

    def do_GET(self):
        try:
            u = urlparse(self.path)
            qs = parse_qs(u.query, keep_blank_values=True)
            if u.path == "/serverinfo":
                leg = "serverinfo"
            elif u.path == "/pair":
                if "clientchallenge" in qs:
                    leg = "clientchallenge"
                elif "serverchallengeresp" in qs:
                    leg = "serverchallengeresp"
                elif "clientpairingsecret" in qs:
                    leg = "clientpairingsecret"
                elif qs.get("phrase", [""])[0] == "getservercert":
                    leg = "getservercert"
                elif qs.get("phrase", [""])[0] == "pairchallenge":
                    leg = "pairchallenge"
                else:
                    raise Fail(f"unknown /pair request: keys={sorted(qs)}")
            else:
                raise Fail(f"unexpected path {u.path}")
            log(f"{leg:22s} GET {u.path}? {' '.join(sorted(qs))}")
            check_order(leg)
            getattr(self, "leg_" + leg)(qs)
        except Fail as e:
            log(f"FAIL: {e}")
            os._exit(2)
        except Exception as e:
            log(f"FAIL: {type(e).__name__}: {e}")
            os._exit(2)

    # ---------------- legs ----------------

    def leg_serverinfo(self, qs):
        # STALE paired=0 on purpose: the bench must tolerate it and start a fresh pairing anyway.
        self.send_xml("<root><hostname>mocksunshine</hostname><username>mock</username>"
                      "<mac>aabbccddee00</mac><uniquedid>mock</uniquedid>"
                      "<localip>127.0.0.1</localip><appversion>7.1.438.0</appversion>"
                      "<paired>0</paired></root>")

    def leg_getservercert(self, qs):
        salt = bytes.fromhex(qs["salt"][0])
        if len(salt) != 16:
            raise Fail(f"salt length {len(salt)} != 16")
        S.client_cert_pem = bytes.fromhex(qs["clientcert"][0]).decode()
        crt = x509.load_pem_x509_certificate(S.client_cert_pem.encode())
        S.client_pubkey = crt.public_key()
        S.client_cert_sig = crt.signature
        S.aeskey = hashlib.sha256(salt + S.pin).digest()[:16]
        S.server_challenge = os.urandom(16)
        S.server_secret = os.urandom(16)
        log(f"PIN dialog open - holding getservercert for {S.delay:.1f}s (bench must WAIT, "
            f"no abort may race this)")
        time.sleep(S.delay)
        log("PIN accepted - releasing getservercert with paired=1 + plaincert")
        self.send_xml(f"<root><paired>1</paired>"
                      f"<plaincert>{S.server_cert_pem.encode().hex()}</plaincert></root>")

    def leg_clientchallenge(self, qs):
        ct = bytes.fromhex(qs["clientchallenge"][0])
        S.client_challenge = aes_dec(S.aeskey, ct)
        plain = (hashlib.sha256(S.client_challenge + S.server_cert_sig + S.server_secret).digest()
                 + S.server_challenge)
        cr = aes_enc(S.aeskey, plain)
        log("clientchallenge decrypted with the PIN-derived key - answering, then RST-close "
            "(Beast-style hard close after the response)")
        self.send_xml(f"<root><paired>1</paired><challengeresponse>{cr.hex()}</challengeresponse>"
                      f"</root>", rst_after=True)

    def leg_serverchallengeresp(self, qs):
        blob = aes_dec(S.aeskey, bytes.fromhex(qs["serverchallengeresp"][0]))
        if len(blob) != 32:
            raise Fail(f"serverchallengeresp plaintext length {len(blob)} != 32")
        S.client_hash = blob          # checked against clientSecret when it arrives next
        pairing_secret = (S.server_secret
                          + S.server_key.sign(S.server_secret, padding.PKCS1v15(),
                                              hashes.SHA256()))
        log("serverchallengeresp decrypted - answering with pairingsecret")
        self.send_xml(f"<root><paired>1</paired><pairingsecret>{pairing_secret.hex()}"
                      f"</pairingsecret></root>")

    def leg_clientpairingsecret(self, qs):
        blob = bytes.fromhex(qs["clientpairingsecret"][0])
        client_secret, sig = blob[:16], blob[16:]
        try:
            S.client_pubkey.verify(sig, client_secret, padding.PKCS1v15(), hashes.SHA256())
        except Exception as e:
            raise Fail(f"clientSecret RSA signature INVALID: {e}")
        expect = hashlib.sha256(S.server_challenge + S.client_cert_sig + client_secret).digest()
        if expect != S.client_hash:
            raise Fail("serverchallengeresp hash != SHA256(srvChal||cliCertSig||cliSecret) - "
                       "mutual crypto mismatch (wrong PIN?)")
        log("clientSecret signature verified against getservercert's clientcert; "
            "mutual hash consistent")
        self.send_xml("<root><paired>1</paired></root>")

    def leg_pairchallenge(self, qs):
        peer = self.connection.getpeercert()
        if not peer:
            raise Fail("pairchallenge arrived WITHOUT a verified mTLS client certificate")
        cn = dict(x[0] for x in peer["subject"]).get("commonName", "?")
        log(f"pairchallenge over TLS - mTLS client certificate accepted (CN={cn})")
        self.send_xml("<root><paired>1</paired></root>")
        log(f"FULL SEQUENCE RECEIVED IN ORDER: {' -> '.join(S.seq)}")
        log("all crypto checks held - SUCCESS")
        threading.Timer(0.75, lambda: os._exit(0)).start()


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--http-port", type=int, default=47989)
    ap.add_argument("--https-port", type=int, default=47984)
    ap.add_argument("--pin", default=os.environ.get("MO_BENCH_PIN", "123456"))
    ap.add_argument("--delay", type=float, default=3.0,
                    help="seconds getservercert blocks mimicking PIN entry")
    ap.add_argument("--client-ca", default=os.path.join(here, "bench-cert.pem"),
                    help="trust anchor for the bench's mTLS client certificate")
    ap.add_argument("--timeout", type=float, default=90.0)
    a = ap.parse_args()

    if len(a.pin) < 4:
        print("--pin must be >= 4 chars", file=sys.stderr)
        return 2
    S.pin = a.pin.encode()
    S.delay = a.delay
    S.server_key, cert, S.server_cert_pem, key_pem = make_server_identity()
    S.server_cert_sig = cert.signature

    plain_http = Server((a.host, a.http_port), Handler)
    tls_http = Server((a.host, a.https_port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as td:
        cp, kp = os.path.join(td, "c.pem"), os.path.join(td, "k.pem")
        with open(cp, "w") as f:
            f.write(S.server_cert_pem)
        with open(kp, "w") as f:
            f.write(key_pem)
        ctx.load_cert_chain(cp, kp)
    ctx.verify_mode = ssl.CERT_OPTIONAL          # request + verify the bench's client cert
    # Re-serialize the client trust anchor with `cryptography`: gen-cert.c writes its PEM with the
    # base64 starting on the BEGIN line (mbedtls_pem_write_buffer without a trailing newline).
    # mbedTLS and Sunshine's OpenSSL tolerate that; Python's ssl store loader does not.
    with open(a.client_ca, "rb") as f:
        anchor = x509.load_pem_x509_certificate(f.read()
                                                ).public_bytes(serialization.Encoding.PEM).decode()
    ctx.load_verify_locations(cadata=anchor)
    tls_http.socket = ctx.wrap_socket(tls_http.socket, server_side=True)

    def watchdog():
        log(f"TIMEOUT after {a.timeout:.0f}s - legs received: {S.seq}")
        os._exit(3)
    threading.Timer(a.timeout, watchdog).start()

    log(f"listening {a.host}:{a.http_port} (http) + {a.host}:{a.https_port} "
        f"(https, mTLS CA={os.path.basename(a.client_ca)}); PIN={a.pin} "
        f"getservercert hold={a.delay:.1f}s")
    threading.Thread(target=plain_http.serve_forever, daemon=True).start()
    try:
        tls_http.serve_forever()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
