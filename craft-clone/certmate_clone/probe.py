"""Looks at the certificate a server presents. Nothing is trusted or sent, only read."""
import socket
import ssl
import warnings

from cryptography import x509

from .errors import AppError


def resolves(host: str) -> bool:
    try:
        return bool(socket.getaddrinfo(host, None))
    except (OSError, UnicodeError):
        return False


def fetch(host: str, port: int, timeout: float = 4.0) -> x509.Certificate:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False  # an inventory must also see expired and self-signed certificates
    context.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = ssl.TLSVersion.TLSv1  # and those of old servers
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    try:
        with socket.create_connection((host, port), timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        if not der:
            raise AppError("The server didn't show a certificate.")
        return x509.load_der_x509_certificate(der)
    except socket.gaierror:
        raise AppError("The name couldn't be found.") from None
    except TimeoutError:
        raise AppError("The server didn't answer in time.") from None
    except ConnectionRefusedError:
        raise AppError("The connection was refused.") from None
    except ssl.SSLError:
        raise AppError("The server answered, but not with TLS.") from None
    except (OSError, ValueError):
        raise AppError("The server couldn't be reached.") from None
