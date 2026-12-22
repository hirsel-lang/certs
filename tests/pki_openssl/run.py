#!/usr/bin/env python3
"""Cross-checks hirsel.ai/pki output with OpenSSL.

Runs the local/pki_openssl program, splits its labelled PEM blocks and asks the
`openssl` command line to verify the chain, read every extension and check both
certification requests. Exits non-zero on the first disagreement.
"""

import argparse
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent

# 2030-01-01T00:00:00Z, inside every certificate's validity.
AT = "1893456000"


def run(command, ok=True):
    proc = subprocess.run(command, capture_output=True, text=True)
    if ok and proc.returncode != 0:
        sys.exit(f"FAIL {' '.join(map(str, command))}\n{proc.stdout}{proc.stderr}")
    return proc


def blocks(text):
    out, label, lines = {}, None, []
    for line in text.splitlines(keepends=True):
        if line.startswith("# "):
            if label:
                out[label] = "".join(lines)
            label, lines = line[2:].strip(), []
        else:
            lines.append(line)
    if label:
        out[label] = "".join(lines)
    return out


def expect(name, text, *needles):
    for needle in needles:
        if needle not in text:
            sys.exit(f"FAIL {name}: missing {needle!r}\n{text}")
    print(f"ok   {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hirsel", default="hirsel")
    parser.add_argument("--openssl", default="openssl")
    opts = parser.parse_args()
    produced = subprocess.run([opts.hirsel, "run", HERE.relative_to(ROOT), "--frozen",
                               "--package-store", "vendor", "--grant", "Stdout"],
                              cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout
    pem = blocks(produced)
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        for label, body in pem.items():
            (work / f"{label}.pem").write_text(body)
        ssl = opts.openssl
        root, mid, leaf = work / "root.pem", work / "intermediate.pem", work / "leaf.pem"
        chain = [ssl, "verify", "-x509_strict", "-attime", AT, "-CAfile", root, "-untrusted", mid]

        out = run([*chain, "-purpose", "sslserver", "-verify_hostname", "svc.example.test", leaf])
        expect("verify chain for svc.example.test (sslserver)", out.stdout, ": OK")
        out = run([*chain, "-purpose", "sslserver", "-verify_ip", "192.0.2.7", leaf])
        expect("verify chain for 192.0.2.7", out.stdout, ": OK")
        out = run([*chain, "-purpose", "sslclient", "-verify_email", "ops@example.test", leaf])
        expect("verify chain for ops@example.test (sslclient)", out.stdout, ": OK")
        out = run([*chain, "-verify_hostname", "other.example.test", leaf], ok=False)
        if out.returncode == 0:
            sys.exit("FAIL verify accepted a name the leaf does not carry")
        print("ok   verify refuses other.example.test")
        out = run([ssl, "verify", "-x509_strict", "-attime", AT, "-CAfile", root, mid])
        expect("verify intermediate under the Ed25519 root", out.stdout, ": OK")

        text = run([ssl, "x509", "-noout", "-text", "-nameopt", "oneline", "-in", leaf]).stdout
        expect(
            "leaf extensions",
            text,
            "Serial Number: 128 (0x80)",
            "Signature Algorithm: ecdsa-with-SHA256",
            "C = NL, ST = Noord-Holland, L = Amsterdam, O = Example, CN = svc.example.test",
            "X509v3 Basic Constraints: critical\n                CA:FALSE",
            "X509v3 Key Usage: critical\n                Digital Signature",
            "TLS Web Server Authentication, TLS Web Client Authentication",
            "DNS:svc.example.test, IP Address:192.0.2.7, IP Address:2001:DB8:0:0:0:0:0:1, "
            "URI:spiffe://example.test/svc, email:ops@example.test",
            "X509v3 Subject Key Identifier",
            "X509v3 Authority Key Identifier",
        )
        text = run([ssl, "x509", "-noout", "-text", "-nameopt", "oneline", "-in", mid]).stdout
        expect(
            "intermediate extensions",
            text,
            "Signature Algorithm: ED25519",
            "CA:TRUE, pathlen:0",
            "Digital Signature, Certificate Sign, CRL Sign",
        )
        text = run([ssl, "x509", "-noout", "-text", "-nameopt", "oneline", "-in", root]).stdout
        expect("root extensions", text, "Public Key Algorithm: ED25519", "CA:TRUE\n")

        boundary = work / "boundary.pem"
        text = run([ssl, "x509", "-noout", "-startdate", "-enddate", "-in", boundary]).stdout
        expect(
            "boundary validity",
            text,
            "notBefore=Dec 31 23:59:59 2049 GMT",
            "notAfter=Jan  1 00:00:00 2050 GMT",
        )
        text = run([ssl, "asn1parse", "-in", boundary]).stdout
        expect("boundary time forms", text, "UTCTIME           :491231235959Z",
               "GENERALIZEDTIME   :20500101000000Z")

        for label in ("request-p256", "request-ed25519"):
            out = run([ssl, "req", "-verify", "-noout", "-text", "-nameopt", "oneline", "-in", work / f"{label}.pem"])
            expect(f"{label} self-signature", out.stdout + out.stderr, "verify OK",
                   "Requested Extensions:", "X509v3 Subject Alternative Name")
    print("all OpenSSL checks passed")


if __name__ == "__main__":
    main()
