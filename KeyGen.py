"""RSA key-pair generation and persistence shared by the client and server."""

import os
import tempfile

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


SUPPORTED_RSA_KEY_SIZES = (2048, 3072, 4096)


def generate_rsa_key_pair(key_size: int = 3072,) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate an RSA private key and its corresponding public key."""
    if key_size not in SUPPORTED_RSA_KEY_SIZES:
        raise ValueError("key_size must be 2048, 3072, or 4096 bits")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def _encrypted_private_pem(private_key, password: bytes) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )


def _replace_private_key(path: str, private_pem: bytes) -> None:
    descriptor, temporary_path = tempfile.mkstemp(
        prefix=os.path.basename(path) + ".",
        suffix=".tmp",
        dir=os.path.dirname(path),
    )
    try:
        with os.fdopen(descriptor, "wb") as target:
            target.write(private_pem)
        os.replace(temporary_path, path)
    except Exception:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)
        raise


def load_or_create_key_pair(role: str, key_dir: str, password: str):
    """Load a password-protected pair or create one without replacing existing keys."""
    if role not in ("client", "server"):
        raise ValueError("role must be 'client' or 'server'")
    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty key password is required.")
    password_bytes = password.encode("utf-8")

    os.makedirs(key_dir, exist_ok=True)
    private_path = os.path.join(key_dir, role + "_private_key.pem")
    public_path = os.path.join(key_dir, role + "_public_key.pem")
    private_exists = os.path.exists(private_path)
    public_exists = os.path.exists(public_path)

    if not private_exists and not public_exists:
        private, public = generate_rsa_key_pair()
        private_pem = _encrypted_private_pem(private, password_bytes)
        public_pem = public.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        created_paths = []
        try:
            for path, pem in (
                (private_path, private_pem),
                (public_path, public_pem),
            ):
                with open(path, "xb") as target:
                    created_paths.append(path)
                    target.write(pem)
        except Exception:
            for path in created_paths:
                if os.path.exists(path):
                    os.remove(path)
            raise
    elif not private_exists or not public_exists:
        raise FileNotFoundError(
            "Incomplete {} RSA key pair in {!r}; restore or remove both key files."
            .format(role, key_dir)
        )

    with open(private_path, "rb") as source:
        private_pem = source.read()
    migrated_unencrypted_key = False
    try:
        private = serialization.load_pem_private_key(
            private_pem, password=password_bytes, backend=default_backend()
        )
    except TypeError:
        private = serialization.load_pem_private_key(
            private_pem, password=None, backend=default_backend()
        )
        migrated_unencrypted_key = True

    with open(public_path, "rb") as source:
        public = serialization.load_pem_public_key(
            source.read(), backend=default_backend()
        )

    if not isinstance(private, rsa.RSAPrivateKey) or private.key_size not in SUPPORTED_RSA_KEY_SIZES:
        raise ValueError("Expected an RSA private key with a supported key size.")
    if not isinstance(public, rsa.RSAPublicKey) or public.key_size not in SUPPORTED_RSA_KEY_SIZES:
        raise ValueError("Expected an RSA public key with a supported key size.")
    if private.public_key().public_numbers() != public.public_numbers():
        raise ValueError("The private and public key files do not match.")

    if migrated_unencrypted_key:
        _replace_private_key(
            private_path, _encrypted_private_pem(private, password_bytes)
        )

    return private, public
