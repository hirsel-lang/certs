#!/usr/bin/env python3
"""Interop for hirsel.ai/acme and the hirsel.ai/certs carrier against Pebble.

Downloads Pebble and pebble-challtestsrv (pinned by SHA-256), starts both, builds the
consumer in this directory and runs it once per case. The consumer speaks real HTTPS and
JWS through `certs.carrier`. Pebble rejects 5% of good nonces (its default), so the
badNonce retry path runs.

Each case is judged by oracles that share no code with the package:
- `openssl verify` of the issued chain against Pebble's root, read from its management
  port, with the order's DNS name as the verified host;
- the order as Pebble holds it, read with this script's own JWS client under the same
  account key: status `valid`, the identifier, the certificate it serves, and for a
  renewal the `replaces` field;
- for TLS-ALPN-01, `openssl s_client -alpn acme-tls/1` against the consumer's responder
  while the challenge is pending: the negotiated protocol, the SAN and the critical
  acmeIdentifier holding SHA-256 of the key authorization computed here;
- for ARI, the renewalInfo window Pebble serves to a plain GET, and the certificate ID
  computed here from the certificate's AKI and serial (RFC 9773 section 4.1);
- every Retry-After wait the consumer took lies inside what Pebble may send.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

PEBBLE_VERSION = "v2.10.3"
BINARIES = {
    "pebble": "7e33cf3e426b67e9e647c44e8cc91683caa8ab331f7a99e5e27fcee291c4c7e2",
    "pebble-challtestsrv": "00b2c5ef525cd8ad56cda898a7cac6169a10b0fd3f2a7456fe0cec92e7b36cb6",
}

PLAIN_PORT = 34001
ACME_PORT = 34000
MANAGEMENT_PORT = 35000
HTTP01_PORT = 35002
ALPN_PORT = 35001
DNS_PORT = 38053
CHALL_PORT = 38055
DIRECTORY = f"https://127.0.0.1:{ACME_PORT}/dir"
# Pebble's Retry-After for a processing authorization or order, in seconds. It sends
# either delay-seconds or an IMF-fixdate this far ahead, at random.
RETRY_AFTER = 2
ZONE = "certs-interop.test"

# (case, mode, name, challenge, renewed case)
CASES = [
    ("http", "issue", f"http01.{ZONE}", "http", None),
    ("dns", "issue", f"dns01.{ZONE}", "dns", None),
    ("alpn", "issue", f"alpn01.{ZONE}", "alpn", None),
    ("renew", "renew", f"http01.{ZONE}", "http", "http"),
]


def sh(*args, **kw):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, **kw).stdout


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def wait_for(what, probe, seconds=30):
    end = time.monotonic() + seconds
    while True:
        try:
            if probe():
                return
        except Exception:
            pass
        if time.monotonic() > end:
            raise SystemExit(f"timed out waiting for {what}")
        time.sleep(0.2)


def der_items(data, pos, end):
    """Yield (tag, start, stop) for each DER element in data[pos:end]."""
    while pos < end:
        tag = data[pos]
        length = data[pos + 1]
        pos += 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[pos:pos + count], "big")
            pos += count
        yield tag, pos, pos + length
        pos += length


def certificate_id(der):
    """RFC 9773 section 4.1: base64url(AKI keyIdentifier) "." base64url(serial DER content)."""
    (_, cs, ce), = list(der_items(der, 0, len(der)))[:1]
    tbs = next(der_items(der, cs, ce))
    fields = list(der_items(der, tbs[1], tbs[2]))
    if fields[0][0] == 0xA0:
        fields = fields[1:]
    serial = der[fields[0][1]:fields[0][2]]
    extensions = next(f for f in fields if f[0] == 0xA3)
    seq = next(der_items(der, extensions[1], extensions[2]))
    for _, es, ee in der_items(der, seq[1], seq[2]):
        parts = list(der_items(der, es, ee))
        if der[parts[0][1]:parts[0][2]] == bytes.fromhex("551d23"):
            value = parts[-1]
            aki = next(der_items(der, value[1], value[2]))
            for tag, ks, ke in der_items(der, aki[1], aki[2]):
                if tag == 0x80:
                    return b64url(der[ks:ke]) + "." + b64url(serial)
    raise ValueError("no authority key identifier")


def pem_blocks(text):
    return re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\n?", text, re.S)


def pem_der(block):
    body = "".join(block.strip().splitlines()[1:-1])
    return base64.b64decode(body)


def rfc3339_ms(text):
    text = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], text)
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)


class Jws:
    """A minimal ACME client of this script's own, signing ES256 with openssl."""

    def __init__(self, key_pem, ca_file):
        self.key_pem = key_pem
        self.context = ssl.create_default_context(cafile=str(ca_file))
        public = sh("openssl", "pkey", "-in", key_pem, "-pubout", "-outform", "DER")[-65:]
        self.jwk = {"crv": "P-256", "kty": "EC", "x": b64url(public[1:33]),
                    "y": b64url(public[33:])}
        canonical = json.dumps(self.jwk, separators=(",", ":"), sort_keys=True).encode()
        self.thumbprint = b64url(hashlib.sha256(canonical).digest())
        self.directory = self.get_json(DIRECTORY)
        self.account = None
        self.orders_url = None

    def open(self, request):
        try:
            return urllib.request.urlopen(request, context=self.context, timeout=30)
        except urllib.error.HTTPError as e:
            return e

    def get_json(self, url):
        with self.open(urllib.request.Request(url)) as r:
            return json.loads(r.read())

    def nonce(self):
        request = urllib.request.Request(self.directory["newNonce"], method="HEAD")
        with self.open(request) as r:
            return r.headers["Replay-Nonce"]

    def sign(self, data):
        der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.key_pem)],
                             input=data, check=True, capture_output=True).stdout
        (_, ss, se), = list(der_items(der, 0, len(der)))
        (_, rs, re_), (_, s2, e2) = list(der_items(der, ss, se))
        r = int.from_bytes(der[rs:re_], "big").to_bytes(32, "big")
        s = int.from_bytes(der[s2:e2], "big").to_bytes(32, "big")
        return r + s

    def post(self, url, payload, use_jwk=False):
        for _ in range(10):
            protected = {"alg": "ES256", "nonce": self.nonce(), "url": url}
            if use_jwk:
                protected["jwk"] = self.jwk
            else:
                protected["kid"] = self.account
            head = b64url(json.dumps(protected).encode())
            body = "" if payload is None else b64url(json.dumps(payload).encode())
            signature = b64url(self.sign(f"{head}.{body}".encode()))
            data = json.dumps({"protected": head, "payload": body,
                               "signature": signature}).encode()
            request = urllib.request.Request(url, data=data, method="POST", headers={
                "Content-Type": "application/jose+json"})
            with self.open(request) as r:
                status, headers, text = r.status, r.headers, r.read()
            if status == 400 and b"badNonce" in text:
                continue
            return status, headers, text
        raise SystemExit("oracle client: ten badNonce refusals in a row")

    def login(self):
        status, headers, text = self.post(self.directory["newAccount"],
                                          {"onlyReturnExisting": True}, use_jwk=True)
        if status != 200:
            raise SystemExit(f"oracle client: account lookup gave {status}: {text!r}")
        self.account = headers["Location"]
        self.orders_url = json.loads(text)["orders"]

    def read(self, url):
        status, headers, text = self.post(url, None)
        if status != 200:
            raise SystemExit(f"oracle client: POST-as-GET {url} gave {status}: {text!r}")
        return headers, text

    def orders(self):
        if self.account is None:
            self.login()
        found = []
        page = self.orders_url
        while page:
            headers, text = self.read(page)
            for url in json.loads(text)["orders"]:
                _, body = self.read(url)
                found.append((url, json.loads(body)))
            page = None
            for value in headers.get_all("Link") or []:
                match = re.match(r'<([^>]+)>;\s*rel="next"', value)
                if match:
                    page = match.group(1)
        return found


class Interop:
    def __init__(self, opts):
        self.opts = opts
        self.work = Path(opts.work).resolve()
        if self.work.exists():
            shutil.rmtree(self.work)
        (self.work / "in").mkdir(parents=True)
        (self.work / "out").mkdir()
        self.failures = []
        self.procs = []
        self.reports = {}
        self.jws = None

    def check(self, case, ok, what):
        print(f"{'PASS' if ok else 'FAIL'} {case}: {what}", flush=True)
        if not ok:
            self.failures.append(f"{case}: {what}")

    # Setup ----------------------------------------------------------------------

    def binaries(self):
        cache = Path(self.opts.cache).resolve()
        cache.mkdir(parents=True, exist_ok=True)
        self.bin = {}
        for name, digest in BINARIES.items():
            archive = cache / f"{name}-{PEBBLE_VERSION}-linux-amd64.tar.gz"
            if not archive.exists():
                url = (f"https://github.com/letsencrypt/pebble/releases/download/{PEBBLE_VERSION}/"
                       f"{name}-linux-amd64.tar.gz")
                with urllib.request.urlopen(url, timeout=120) as r:
                    archive.write_bytes(r.read())
            got = hashlib.sha256(archive.read_bytes()).hexdigest()
            if got != digest:
                raise SystemExit(f"{archive.name}: SHA-256 {got}, pinned {digest}")
            target = self.work / "bin"
            with tarfile.open(archive) as t:
                member = t.getmember(f"{name}-linux-amd64/linux/amd64/{name}")
                member.name = name
                t.extract(member, target, filter="data")
            path = target / name
            path.chmod(0o755)
            self.bin[name] = path

    def certificates(self):
        d = self.work / "tls"
        d.mkdir()
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
           "-nodes", "-keyout", d / "ca.key", "-out", d / "ca.pem", "-days", "2",
           "-subj", "/CN=certs interop CA",
           "-addext", "basicConstraints=critical,CA:TRUE",
           "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
           "-keyout", d / "leaf.key", "-out", d / "leaf.csr", "-subj", "/CN=127.0.0.1")
        (d / "leaf.ext").write_text("subjectAltName=IP:127.0.0.1\n"
                                    "basicConstraints=critical,CA:FALSE\n"
                                    "keyUsage=critical,digitalSignature\n"
                                    "extendedKeyUsage=serverAuth\n")
        sh("openssl", "x509", "-req", "-in", d / "leaf.csr", "-CA", d / "ca.pem", "-CAkey",
           d / "ca.key", "-CAcreateserial", "-out", d / "leaf.pem", "-days", "2",
           "-extfile", d / "leaf.ext")
        shutil.copy(d / "ca.pem", self.work / "in" / "ca.pem")
        # The ACME account key: PKCS#8 DER for the consumer's Secret grant, PEM for the
        # oracle client.
        sh("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
           "-out", d / "account.pem")
        sh("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", d / "account.pem", "-outform",
           "DER", "-out", d / "account.der")
        (d / "supply.ext").write_text("subjectAltName=DNS:manual.test\n"
                                       "basicConstraints=critical,CA:FALSE\n"
                                       "keyUsage=critical,digitalSignature\n"
                                       "extendedKeyUsage=serverAuth\n")
        algorithms = [("P-256", ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                      ("P-384", ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"]),
                      ("Ed25519", ["ed25519"])]
        if self.opts.case != "pebble":
            algorithms.extend([("RSA-2048", ["rsa:2048"]), ("RSA-4096", ["rsa:4096"]),
                               ("other", ["rsa:2048"])])
        for kind, alg in algorithms:
            sh("openssl", "req", "-newkey", *alg, "-nodes", "-keyout", d / "supply.key",
               "-out", d / "supply.csr", "-subj", "/CN=manual.test")
            leaf = self.work / "in" / f"{kind}.pem"
            sh("openssl", "x509", "-req", "-in", d / "supply.csr", "-CA", d / "ca.pem",
               "-CAkey", d / "ca.key", "-out", leaf, "-days", "2", "-extfile", d / "supply.ext")
            sh("openssl", "verify", "-CAfile", d / "ca.pem", "-verify_hostname", "manual.test", leaf)
            leaf.write_bytes(leaf.read_bytes() + (d / "ca.pem").read_bytes())
            sh("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", d / "supply.key", "-outform",
               "DER", "-out", self.work / "in" / f"{kind}.der")
        self.tls = d

    def spawn(self, label, args, env=None):
        log = open(self.work / f"{label}.log", "w")
        proc = subprocess.Popen([str(a) for a in args], stdout=log, stderr=subprocess.STDOUT,
                                env=env)
        self.procs.append(proc)
        return proc

    def plain_peer(self):
        """Pebble pins HTTPS in both its listener and its JWS URL comparison.
        Build the pinned source with just those two choices changed to HTTP.
        Keep management on TLS and all nonce, EAB and signature checks intact.
        """
        archive = Path(self.opts.cache) / "peer.tar.gz"
        if not archive.exists():
            url = f"https://codeload.github.com/letsencrypt/pebble/tar.gz/refs/tags/{PEBBLE_VERSION}"
            with urllib.request.urlopen(url, timeout=120) as response:
                archive.write_bytes(response.read())
        if hashlib.sha256(archive.read_bytes()).hexdigest() != (
                "72917977cea0773a1e34ef7bf944db5d6f2917df86c636faf29becfb8cfd4456"):
            raise SystemExit("Pebble source digest mismatch")
        with tarfile.open(archive) as source:
            source.extractall(self.work, filter="data")
        tree = self.work / f"pebble-{PEBBLE_VERSION[1:]}"
        main = tree / "cmd/pebble/main.go"
        text = main.read_text()
        start = text.rindex("err = http.ListenAndServeTLS(")
        end = text.index("muxHandler)", start)
        main.write_text(text[:start] + "err = http.ListenAndServe(c.Pebble.ListenAddress, " + text[end:])
        wfe = tree / "wfe/wfe.go"
        text = wfe.read_text()
        assert text.count('Scheme: "https"') == 1
        wfe.write_text(text.replace('Scheme: "https"', 'Scheme: "http"'))
        binary = self.work / "bin/pebble-http"
        subprocess.run(["go", "build", "-mod=readonly", "-o", binary, "./cmd/pebble"],
                       cwd=tree, check=True, env={**os.environ, "GOPROXY": "https://proxy.golang.org"})
        return binary

    def start(self, plain=False):
        if not plain:
            self.start_challenges()
        self.directory = f"http://127.0.0.1:{PLAIN_PORT}/dir" if plain else DIRECTORY
        self.start_ca(PLAIN_PORT if plain else ACME_PORT, plain)

    def start_challenges(self):
        self.spawn("challtestsrv", [
            self.bin["pebble-challtestsrv"],
            "-http01", f"127.0.0.1:{HTTP01_PORT}", "-https01", "", "-doh", "",
            "-tlsalpn01", "", "-dnsserver", f"127.0.0.1:{DNS_PORT}",
            "-management", f"127.0.0.1:{CHALL_PORT}", "-defaultIPv4", "127.0.0.1",
            "-defaultIPv6", ""])

    def start_ca(self, port, plain):
        config = {"pebble": {
            "listenAddress": f"127.0.0.1:{port}",
            "managementListenAddress": f"127.0.0.1:{MANAGEMENT_PORT}",
            "certificate": str(self.tls / "leaf.pem"),
            "privateKey": str(self.tls / "leaf.key"),
            "httpPort": HTTP01_PORT, "tlsPort": ALPN_PORT,
            "ocspResponderURL": "", "externalAccountBindingRequired": True,
            "externalAccountMACKeys": {"interop": b64url(b"made-up-interoperability-key-123")},
            "retryAfter": {"authz": RETRY_AFTER, "order": RETRY_AFTER},
            "keyAlgorithm": "ecdsa",
            "profiles": {"default": {"description": "default", "validityPeriod": 7776000}},
        }}
        (self.work / "pebble.json").write_text(json.dumps(config))
        env = {k: v for k, v in os.environ.items() if not k.startswith("PEBBLE_")}
        env["PEBBLE_VA_NOSLEEP"] = "1"
        self.spawn("pebble", [self.plain_peer() if plain else self.bin["pebble"], "-config", self.work / "pebble.json",
                              "-dnsserver", f"127.0.0.1:{DNS_PORT}"], env=env)
        context = ssl.create_default_context(cafile=str(self.tls / "ca.pem"))
        wait_for("pebble", lambda: urllib.request.urlopen(self.directory, context=context,
                                                          timeout=2).status == 200)
        with urllib.request.urlopen(f"https://127.0.0.1:{MANAGEMENT_PORT}/roots/0",
                                    context=context, timeout=10) as r:
            (self.work / "pebble-root.pem").write_bytes(r.read())
        if not plain:
            self.jws = Jws(self.tls / "account.pem", self.tls / "ca.pem")

    def stop(self):
        for proc in self.procs:
            proc.terminate()
        for proc in self.procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()

    # Consumer -------------------------------------------------------------------

    def build(self):
        digest = hashlib.sha256((self.work / "in" / "ca.pem").read_bytes()).hexdigest()
        net = (f"Net=Connect 127.0.0.1/32 {ACME_PORT}-{ACME_PORT};"
               f"Connect 127.0.0.1/32 {PLAIN_PORT}-{PLAIN_PORT};"
               f"Connect 127.0.0.1/32 {CHALL_PORT}-{CHALL_PORT};"
               f"Listen 127.0.0.1/32 {ALPN_PORT}-{ALPN_PORT};"
               f"Tls 127.0.0.1 {ACME_PORT}-{ACME_PORT} Roots=sha256:{digest}")
        command = [self.opts.hirsel, "build", HERE.relative_to(ROOT), "--frozen", "--package-store", "vendor",
                   "-o", self.work.relative_to(ROOT) / "consumer",
                   "--grant", "Clock", "--grant", "Tasks", "--grant", "Random",
                   "--grant", "Stdout",
                   "--grant", f"Secret:account=file:{(self.tls / 'account.der').relative_to(self.work)} sign(p256)",
                   "--grant", net, "--dir", "in", "--dir", "out"]
        subprocess.run([str(c) for c in command], check=True, cwd=ROOT)

    def rsa(self):
        seen = []
        with subprocess.Popen([self.work / "consumer", "rsa", str(ALPN_PORT)], cwd=self.work,
                              stdout=subprocess.PIPE, text=True) as proc:
            for line in proc.stdout:
                if not line.startswith("rsa-ready "):
                    print(line, end="")
                    continue
                kind = line.split()[1]
                seen.append(kind)
                peer = sh("openssl", "s_client", "-connect", f"127.0.0.1:{ALPN_PORT}",
                          "-tls1_3", "-servername", "manual.test", "-alpn", "http/1.1",
                          "-verify_hostname", "manual.test", "-verify_return_error",
                          "-CAfile", self.tls / "ca.pem", "-showcerts", input=b"", timeout=20)
                expected = (self.work / "in" / f"{kind}.pem").read_text()
                self.check("supply", pem_blocks(peer.decode())[0] == pem_blocks(expected)[0],
                           f"served {kind} over verified TLS 1.3 after refusing a mismatched key")
            self.check("supply", proc.wait(timeout=30) == 0 and seen == ["RSA-2048", "RSA-4096"],
                       f"rotation order {seen}")

    def consumer(self, case, mode, name, challenge, prior):
        args = [case, mode, name, challenge, self.directory, str(CHALL_PORT), str(ALPN_PORT)]
        if prior:
            args.append(prior)
        launch = [self.work / "consumer", *args]
        proc = subprocess.Popen([str(a) for a in launch], cwd=self.work, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        timer = threading.Timer(300, proc.kill)
        timer.start()
        try:
            for text in proc.stdout:
                sys.stdout.write(text)
                if text.startswith("alpn-ready "):
                    self.alpn_oracle(case, text.split()[1])
            proc.wait()
        finally:
            timer.cancel()
        self.check(case, proc.returncode == 0, f"consumer exited {proc.returncode}")
        report = {}
        path = self.work / "out" / f"{case}.report"
        if not path.exists():
            self.check(case, False, "consumer wrote no report")
            return report
        for text in path.read_text().splitlines():
            key, _, value = text.partition(" ")
            report.setdefault(key, []).append(value)
        self.reports[case] = report
        return report

    # Oracles --------------------------------------------------------------------

    def alpn_oracle(self, case, name):
        """The handshake Pebble's VA makes, made by openssl while the challenge is pending."""
        pending = [o for _, o in self.jws.orders()
                   if o["status"] == "pending"
                   and o["identifiers"] == [{"type": "dns", "value": name}]]
        token = None
        for order in pending:
            for authz in order["authorizations"]:
                _, body = self.jws.read(authz)
                for c in json.loads(body)["challenges"]:
                    if c["type"] == "tls-alpn-01" and c["status"] == "pending":
                        token = c["token"]
        self.check(case, token is not None, "Pebble holds a pending tls-alpn-01 challenge")
        if token is None:
            return
        done = subprocess.run(
            ["openssl", "s_client", "-connect", f"127.0.0.1:{ALPN_PORT}", "-servername", name,
             "-alpn", "acme-tls/1", "-showcerts"],
            input="", text=True, capture_output=True, timeout=30)
        self.check(case, "ALPN protocol: acme-tls/1" in done.stdout,
                   "s_client negotiated acme-tls/1")
        blocks = pem_blocks(done.stdout)
        self.check(case, len(blocks) == 1, "responder sent one certificate")
        if not blocks:
            return
        cert = self.work / f"{case}.challenge.pem"
        cert.write_text(blocks[0])
        san = sh("openssl", "x509", "-in", cert, "-noout", "-ext", "subjectAltName").decode()
        self.check(case, f"DNS:{name}" in san and san.count("DNS:") == 1,
                   f"challenge certificate SAN is exactly {name}")
        digest = hashlib.sha256(f"{token}.{self.jws.thumbprint}".encode()).digest()
        # id-pe-acmeIdentifier, critical, OCTET STRING wrapping the 32-byte digest.
        extension = (bytes.fromhex("06082b0601050507011f") +
                     bytes.fromhex("0101ff") + bytes.fromhex("0422") + bytes.fromhex("0420") +
                     digest)
        self.check(case, extension in pem_der(blocks[0]),
                   "critical acmeIdentifier holds SHA-256 of the key authorization")

    def verify_chain(self, case, name):
        chain = (self.work / "out" / f"{case}.chain.pem").read_text()
        blocks = pem_blocks(chain)
        self.check(case, len(blocks) >= 2, "chain has a leaf and an intermediate")
        (self.work / f"{case}.leaf.pem").write_text(blocks[0])
        (self.work / f"{case}.rest.pem").write_text("".join(blocks[1:]))
        done = subprocess.run(
            ["openssl", "verify", "-CAfile", str(self.work / "pebble-root.pem"),
             "-untrusted", str(self.work / f"{case}.rest.pem"), "-verify_hostname", name,
             "-purpose", "sslserver", str(self.work / f"{case}.leaf.pem")],
            text=True, capture_output=True)
        self.check(case, done.returncode == 0 and ": OK" in done.stdout,
                   f"openssl verify against Pebble's root: {done.stdout.strip()} "
                   f"{done.stderr.strip()}")
        return pem_der(blocks[0])

    def order_oracle(self, case, name, leaf, replaces=None):
        mine = [(u, o) for u, o in self.jws.orders()
                if o["identifiers"] == [{"type": "dns", "value": name}]
                and o.get("status") == "valid" and "certificate" in o]
        served = None
        for url, order in mine:
            _, body = self.jws.read(order["certificate"])
            blocks = pem_blocks(body.decode())
            if blocks and pem_der(blocks[0]) == leaf:
                served = order
        self.check(case, served is not None,
                   "Pebble holds a valid order whose certificate is the consumer's leaf")
        if replaces is not None and served is not None:
            self.check(case, served.get("replaces") == replaces,
                       f"the order replaces {replaces} (Pebble: {served.get('replaces')})")

    def ari_oracle(self, case, cert_id, reported):
        url = self.jws.directory["renewalInfo"].rstrip("/") + "/" + cert_id
        info = self.jws.get_json(url)["suggestedWindow"]
        want = f"{rfc3339_ms(info['start'])} {rfc3339_ms(info['end'])}"
        self.check(case, reported == [want], f"ARI window {reported} matches Pebble's {want}")

    def waits_oracle(self):
        waits = [v for r in self.reports.values() for v in r.get("wait", [])]
        self.check("all", len(waits) > 0, f"the consumer honoured {len(waits)} Retry-After")
        for w in waits:
            step, ms = w.split()
            # delay-seconds gives exactly RETRY_AFTER s; an IMF-fixdate, read against the
            # wall clock at whole-second precision, gives up to one second less.
            self.check("all", (RETRY_AFTER - 1) * 1000 <= int(ms) <= RETRY_AFTER * 1000,
                       f"Retry-After wait {ms} ms after {step}")

    # Cases ----------------------------------------------------------------------

    def run(self):
        self.certificates()
        self.build()
        if self.opts.case != "pebble":
            self.rsa()
        if self.opts.case == "rsa":
            return
        self.binaries()
        self.start()
        leaves = {}
        for case, mode, name, challenge, prior in CASES:
            print(f"--- {case}", flush=True)
            report = self.consumer(case, mode, name, challenge, prior)
            outcome = report.get("outcome", ["missing"])
            self.check(case, outcome == ["issued"], f"outcome {outcome}")
            if outcome != ["issued"]:
                continue
            proof = f"{'tls-alpn' if challenge == 'alpn' else challenge}-01"
            # Pebble reuses a valid authorization half the time, and then asks for no proof.
            allowed = ([[proof], None] if prior else [[proof]])
            self.check(case, report.get("proof") in allowed, f"published {report.get('proof')}")
            if challenge == "alpn":
                self.check(case, int(report.get("alpn-handshakes", ["0"])[0]) >= 1,
                           "Pebble's VA completed a handshake with the responder")
            leaf = self.verify_chain(case, name)
            leaves[case] = leaf
            replaces = None
            if prior:
                replaces = certificate_id(leaves[prior])
                self.check(case, report.get("replaces") == [replaces],
                           f"consumer's certificate ID {report.get('replaces')} is {replaces}")
                self.ari_oracle(case, replaces, report.get("ari"))
            self.order_oracle(case, name, leaf, replaces)
        self.waits_oracle()
        self.check("supply", self.reports["http"].get("supply") == [
            "P-256 installed", "Ed25519 installed", "unsupported leaf key P-384"],
            str(self.reports["http"].get("supply")))
        old_root = (self.work / "pebble-root.pem").read_bytes()
        first = self.procs.pop()
        first.terminate()
        first.wait(timeout=10)
        (self.work / "pebble.log").rename(self.work / "pebble-https.log")
        self.start(plain=True)
        self.check("plain", old_root != (self.work / "pebble-root.pem").read_bytes(),
                   "independent issuer and account database")
        name = f"plain.{ZONE}"
        report = self.consumer("plain", "issue", name, "http", None)
        self.check("plain", report.get("budgets") == ["none"], "no preset on second CA")
        self.check("plain", report.get("outcome") == ["issued"], "HTTP issuance with required EAB")
        if report.get("outcome") == ["issued"]:
            self.verify_chain("plain", name)
        nonces = sum(int(r.get("badnonce", ["0"])[0]) for r in self.reports.values())
        print(f"badNonce refusals retried: {nonces}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hirsel", default="hirsel")
    parser.add_argument("--case", choices=["all", "pebble", "rsa"], default="all")
    parser.add_argument("--work", required=True)
    parser.add_argument("--cache", required=True, help="where the Pebble archives are kept")
    opts = parser.parse_args()
    interop = Interop(opts)
    try:
        interop.run()
    finally:
        interop.stop()
    if interop.failures:
        print("\nFAILED:\n  " + "\n  ".join(interop.failures))
        for label in ("pebble", "challtestsrv"):
            if not (interop.work / f"{label}.log").exists():
                continue
            print(f"\n--- {label}.log (tail)")
            print("".join((interop.work / f"{label}.log").read_text().splitlines(True)[-40:]))
        sys.exit(1)
    print("\nall interop cases passed")


if __name__ == "__main__":
    main()
