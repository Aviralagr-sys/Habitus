"""E-mailed password resets: the mail server's certificate must be checked, or its password can be read by anyone in between (found in C-5).
A small local SMTP server with STARTTLS and a throwaway self-signed certificate stands in for the real mail host. No network, no real keys."""
import datetime
import socket
import ssl
import threading

import pytest

from telemetry import gateway

crypto = pytest.importorskip("cryptography")


def _self_signed(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, True, False, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    pem, keyfile = tmp_path / "cert.pem", tmp_path / "key.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return pem, keyfile


def _serve(listener, ctx, got):
    """One connection: EHLO, STARTTLS, then a single message. Records what arrived."""
    try:
        conn, _ = listener.accept()
        conn.settimeout(10)
        rd = conn.makefile("rb")
        conn.sendall(b"220 test\r\n")
        tls = False
        while True:
            line = rd.readline().strip().decode()
            cmd = line.upper()
            if cmd.startswith("EHLO"):
                conn.sendall(b"250-test\r\n" + (b"250 OK\r\n" if tls else b"250 STARTTLS\r\n"))
            elif cmd == "STARTTLS":
                conn.sendall(b"220 go\r\n")
                conn = ctx.wrap_socket(conn, server_side=True)
                rd, tls = conn.makefile("rb"), True
            elif cmd.startswith(("MAIL", "RCPT")):
                conn.sendall(b"250 OK\r\n")
            elif cmd == "DATA":
                conn.sendall(b"354 end with .\r\n")
                lines = []
                while (ln := rd.readline()) not in (b".\r\n", b""):
                    lines.append(ln)
                got["message"] = b"".join(lines).decode()
                conn.sendall(b"250 queued\r\n")
            elif cmd == "QUIT" or not line:
                conn.sendall(b"221 bye\r\n") if line else None
                break
            else:
                conn.sendall(b"250 OK\r\n")
    except (ssl.SSLError, OSError):
        got["failed"] = True            # the client walked away, which is what a certificate it does not trust looks like
    finally:
        listener.close()


@pytest.fixture
def mail_host(tmp_path, monkeypatch):
    pem, keyfile = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem, keyfile)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    got = {}
    t = threading.Thread(target=_serve, args=(listener, ctx, got), daemon=True)
    t.start()
    monkeypatch.setenv("TELEMETRY_SMTP_HOST", "localhost")
    monkeypatch.setenv("TELEMETRY_SMTP_PORT", str(listener.getsockname()[1]))
    monkeypatch.delenv("TELEMETRY_SMTP_USER", raising=False)
    yield pem, got
    t.join(5)


def test_send_mail_refuses_a_server_whose_certificate_it_does_not_trust(mail_host):
    _, got = mail_host
    with pytest.raises(ssl.SSLCertVerificationError):
        gateway.send_mail("a@example.invalid", "subject", "secret body")
    assert "message" not in got


def test_send_mail_delivers_over_starttls_when_the_certificate_is_trusted(mail_host, monkeypatch):
    pem, got = mail_host
    real = ssl.create_default_context
    monkeypatch.setattr(ssl, "create_default_context", lambda *a, **k: real(cafile=str(pem)))
    gateway.send_mail("a@example.invalid", "reset", "hello there")
    assert "hello there" in got["message"] and "Subject: reset" in got["message"]
