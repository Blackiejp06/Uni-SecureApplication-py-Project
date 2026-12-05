# created
import base64
import hashlib
import json
import os
import socket
import struct
import datetime
import sys
import argparse
import shutil
import tempfile
import time
import stat
import threading
import tempfile
import uuid
import getpass

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from KeyGen import SUPPORTED_RSA_KEY_SIZES, load_or_create_key_pair

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

#block size is 64 KB, can only be set to a max of 32 GB
BLOCK_SIZE = 64 * 1024
#max frame size is 2 MB,
MAX_FRAME = 2 * 1024 * 1024
#set default port 
PORT = 5757
#where files are stored
PATH = os.path.dirname(os.path.abspath(__file__))
#defaults to listen on all interfaces
HOST = "0.0.0.0"
#max number of queued connections
LISTEN_BACKLOG = 128
#2 BG MAX
MAX_UPLOAD_SIZE = 2 * 1024 * 1024 * 1024 
INTEGRITY_CHECK_INTERVAL_SECONDS = 60 * 60
INTEGRITY_MANIFEST = os.path.join(PATH, "integrity_checksums.json")
integrity_manifest_lock = threading.Lock()
print_lock = threading.Lock()

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")

def start_upload_server(host="0.0.0.0", port=5757, key_dir=PATH, key_password=None):

    if key_password is None:
        key_password = getpass.getpass("Server private-key passphrase: ")
    server_private, server_public = load_key_pair(
        "server", key_dir, key_password
    )

    upload_dir = os.path.join(PATH, "uploads")
    os.makedirs(upload_dir, exist_ok=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:

        listener.setsockopt(
            socket.SOL_SOCKET, socket.SO_REUSEADDR, 1
        )

        listener.bind((host, port))
        listener.listen(5)

        print("Upload server listening on port", port)

        while True:
            connection, address = listener.accept()

            print("Connection from:", address)

            with connection:
                receive_upload(connection,server_private,upload_dir)

# Only clients whose public keys are registered here can upload.
TRUSTED_CLIENTS = {
    "client01": os.path.join(os.path.dirname(PATH), "Client", "client_public_key.pem")
}


def receive_upload(connection, server_private, upload_dir, header=None):
    """Receive, decrypt and verify one client file upload."""

    temporary_path = None

    try:
        os.makedirs(upload_dir, exist_ok=True)

        # 1. Receive upload information.
        if header is None:
            header = parse_json(receive_frame(connection))

        if header.get("type") != "UPLOAD":
            raise ValueError("Invalid upload request.")

        client_id = header.get("client_id")

        # 2. Authenticate the client against the trusted registry.
        if not isinstance(client_id, str) or client_id not in TRUSTED_CLIENTS:
            raise PermissionError("Unauthorised client.")

        client_public_path = TRUSTED_CLIENTS[client_id]

        with open(client_public_path, "rb") as key_file:
            client_public = load_public(key_file.read())

        filename = safe_filename(header.get("filename"))
        file_size = header.get("size")

        if type(file_size) is not int or not 0 <= file_size <= MAX_UPLOAD_SIZE:
            raise ValueError("Invalid or excessive file size.")

        signature = unb64(header.get("signature"))
        wrapped_key = unb64(header.get("wrapped_key"))
        nonce_prefix = unb64(header.get("nonce_prefix"))

        if len(nonce_prefix) != 4:
            raise ValueError("Invalid nonce prefix.")

        # 3. Recover the AES-256 session key using the server private key.
        session_key = server_private.decrypt(wrapped_key, oaep())

        if len(session_key) != 32:
            raise ValueError("Invalid AES-256 session key.")

        aes = AESGCM(session_key)

        # 4. Receive and decrypt the file in 64 KB chunks.
        descriptor, temporary_path = tempfile.mkstemp(
            prefix="upload_",
            suffix=".tmp",
            dir=upload_dir
        )

        total_received = 0
        sequence = 0

        with os.fdopen(descriptor, "wb") as output:
            while total_received < file_size:
                encrypted_chunk = receive_frame(connection)

                expected_size = min(
                    BLOCK_SIZE, file_size - total_received
                )

                # AES-GCM adds a 16-byte authentication tag.
                if len(encrypted_chunk) != expected_size + 16:
                    raise ValueError("Invalid encrypted chunk size.")

                nonce = nonce_prefix + struct.pack("!Q", sequence)

                aad = (
                    b"UPLOAD1"
                    + client_id.encode("utf-8")
                    + struct.pack("!Q", sequence)
                )

                plaintext = aes.decrypt(nonce, encrypted_chunk, aad)

                if len(plaintext) != expected_size:
                    raise ValueError("Invalid decrypted chunk size.")

                output.write(plaintext)
                total_received += len(plaintext)
                sequence += 1

        # 5. Verify the client's SHA-512 RSA-PSS signature.
        verify_file(client_public, signature, temporary_path)

        # 6. Save only after successful signature verification.
        final_name = "{}_{}".format(uuid.uuid4().hex, filename)
        final_path = os.path.join(upload_dir, final_name)

        os.replace(temporary_path, final_path)
        temporary_path = None
        """activity 3"""
        record_file_integrity(
            os.path.join("uploads", final_name), final_path
        )

        send_frame(connection, json_bytes({
            "status": "success",
            "message": "Upload accepted and signature verified.",
            "filename": final_name
        }))

        print("Accepted verified upload from:", client_id)
        print("Saved file:", final_path)

        return final_path

    except Exception as error:

        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)

        try:
            send_frame(connection, json_bytes({
                "status": "rejected",
                "message": str(error)
            }))
        except Exception:
            pass

#used to get the current time 
class Time: 
    @staticmethod
    def time():
        return datetime.datetime.now().strftime("%H:%M:%S")
    @staticmethod
    def datetime():
        return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

#used for colored output in the terminal
class colors:
    green = '\033[92m'
    red = '\033[91m'
    reset = '\033[0m'

#used for logging debug messages to a file
class debugger:
    debugcount = 0
    debugfile = "debug_" + Time.datetime().replace(" ", "_").replace(":", "-") + ".log"
    @staticmethod
    def debugwrite(message):
        try:
            mode = "w" if debugger.debugcount == 0 else "a"

            with open(debugger.debugfile, mode) as f:
                if debugger.debugcount == 0:
                    f.write("Debug Log\n")

                f.write(message + "\n")

            debugger.debugcount += 1
        except Exception as e:
            print("Error writing to debug log: {}".format(e))
            pass

    @staticmethod
    def debuglibrary():
        debugger.debugwrite("Libraries Check")

        Exit = False
        try:
            import cryptography.hazmat
            print(colors.green+ "Cryptography library is installed.")
            debugger.debugwrite("Cryptography library is installed.")
        except ImportError:
            print(colors.red + "Cryptography library needs to be installed")
            debugger.debugwrite("Cryptography library needs to be installed")
            Exit = True
        try:
            import base64
            print(colors.green   + "Base64 library is installed.")
            debugger.debugwrite("Base64 library is installed.")
        except ImportError:
            print(colors.red + "Base64 library needs to be installed")
            debugger.debugwrite("Base64 library needs to be installed")
            Exit = True
        try:
            import hashlib
            print(colors.green + "Hashlib library is installed.")
            debugger.debugwrite("Hashlib library is installed.")
        except ImportError:
            print(colors.red + "Hashlib library needs to be installed")
            debugger.debugwrite("Hashlib library needs to be installed")
            Exit = True
        try:
            import json
            print(colors.green + "JSON library is installed.")
            debugger.debugwrite("JSON library is installed.")
        except ImportError:
            print(colors.red + "JSON library needs to be installed")
            debugger.debugwrite("JSON library needs to be installed")
            Exit = True
        try:
            import os
            print(colors.green + "OS library is installed.")
            debugger.debugwrite("OS library is installed.")
        except ImportError:
            print(colors.red + "OS library needs to be installed")
            debugger.debugwrite("OS library needs to be installed")
            Exit = True
        try:    
            import socket
            print(colors.green + "Socket library is installed.")
            debugger.debugwrite("Socket library is installed.")
        except ImportError:
            print(colors.red + "Socket library needs to be installed")
            debugger.debugwrite("Socket library needs to be installed")
            Exit = True
        try:
            import struct
            print(colors.green + "Struct library is installed.")
            debugger.debugwrite("Struct library is installed.")
        except ImportError:
            print(colors.red + "Struct library needs to be installed")
            debugger.debugwrite("Struct library needs to be installed")
            Exit = True
        try:
            import datetime
            print(colors.green + "Datetime library is installed.")
            debugger.debugwrite("Datetime library is installed.")
        except ImportError:
            print(colors.red + "Datetime library needs to be installed")
            debugger.debugwrite("Datetime library needs to be installed")
            Exit = True
        try:
            import sys
            print(colors.green + "Sys library is installed.")
            debugger.debugwrite("Sys library is installed.")
        except ImportError:
            print(colors.red + "Sys library needs to be installed")
            debugger.debugwrite("Sys library needs to be installed")
            Exit = True
        try:
            import argparse
            print(colors.green + "Argparse library is installed.")
            debugger.debugwrite("Argparse library is installed.")
        except ImportError:
            print(colors.red + "Argparse library needs to be installed")
            debugger.debugwrite("Argparse library needs to be installed")
            Exit = True
        try:
            import shutil
            print(colors.green + "Shutil library is installed.")
            debugger.debugwrite("Shutil library is installed.")
        except ImportError:
            print(colors.red + "Shutil library needs to be installed")
            debugger.debugwrite("Shutil library needs to be installed")
            Exit = True
        try:
            import tempfile
            print(colors.green + "Tempfile library is installed.")
            debugger.debugwrite("Tempfile library is installed.")
        except ImportError:
            print(colors.red + "Tempfile library needs to be installed")
            debugger.debugwrite("Tempfile library needs to be installed")
            Exit = True
        try:
            import time
            print(colors.green + "Time library is installed.")
            debugger.debugwrite("Time library is installed.")
        except ImportError:
            print(colors.red + "Time library needs to be installed")
            debugger.debugwrite("Time library needs to be installed")
            Exit = True
        try:
            import stat
            print(colors.green + "Stat library is installed.")
            debugger.debugwrite("Stat library is installed.")
        except ImportError:
            print(colors.red + "Stat library needs to be installed")
            debugger.debugwrite("Stat library needs to be installed")
            Exit = True
        try:
            import threading
            print(colors.green + "Threading library is installed.")
            debugger.debugwrite("Threading library is installed.")
        except ImportError:
            print(colors.red + "Threading library needs to be installed")
            debugger.debugwrite("Threading library needs to be installed")
            Exit = True
            
        if Exit == True:
            sys.exit()

#logs messages with a timestamp and label, ensuring thread-safe printing
def log(label, message):
    print_lock = threading.Lock()
    with print_lock:
        print("[{}] {} {}".format(Time.time(), label, message), flush=True)

def json_bytes(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def parse_json(data):
    value = json.loads(data.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object.")
    return value


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value):
    if not isinstance(value, str):
        raise ValueError("Expected Base64 text.")
    return base64.b64decode(value.encode("ascii"), validate=True)


def receive_exact(connection, count):
    # TCP may split one application message over many recv() calls.
    result = bytearray()
    while len(result) < count:
        block = connection.recv(min(65536, count - len(result)))
        if not block:
            raise ValueError("Connection closed before transfer completion.")
        result.extend(block)
    return bytes(result)


def send_frame(connection, payload):
    if not 1 <= len(payload) <= MAX_FRAME:
        raise ValueError("Frame length outside the permitted range.")
    connection.sendall(struct.pack("!I", len(payload)) + payload)


def receive_frame(connection):
    length = struct.unpack("!I", receive_exact(connection, 4))[0]
    if not 1 <= length <= MAX_FRAME:
        raise ValueError("Invalid frame length.")
    return receive_exact(connection, length)


def oaep():
    # Compatibility with older backends that support only SHA-1 in OAEP.
    # Both endpoints MUST use identical OAEP settings. This wraps only the
    # AES session key; file signatures and fingerprints still use SHA-512.
    return padding.OAEP(
        mgf=padding.MGF1(hashes.SHA1()),
        algorithm=hashes.SHA1(), label=None
    )

#pss padding is used for RSA signatures, it adds randomness to the signature to make it more secure
def probabalistic_signature_scheme():
    # salt is a random value to make signatures unique for the same message 
    return padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64)

# Allows the program to handle new and old cryptography APIs key signer(), key.sign()
class FileSigner:
    def __init__(self, key):
        self.key = key
        #checks if it's old api
        self.legacy = hasattr(key, "signer")
        if self.legacy:
            self.context = key.signer(probabalistic_signature_scheme(), hashes.SHA512())
        else:
            self.context = hashes.Hash(hashes.SHA512(), backend=default_backend())

    def update(self, data):
        #using update to process data as continuous input
        self.context.update(data)

    def finalize(self):
        if self.legacy:
            return self.context.finalize()
        # Imported/used only for modern backends; old installations need no Prehashed
        from cryptography.hazmat.primitives.asymmetric import utils
        return self.key.sign(self.context.finalize(), probabalistic_signature_scheme(),
                             utils.Prehashed(hashes.SHA512()))

#rsa sign creates a signer using the private key, feeds the data into the signer, and returns the signature     
def rsa_sign(key, data):
    signer = FileSigner(key)
    signer.update(data)
    return signer.finalize()

#rsa verify checks which api is available
def rsa_verify(key, signature, data):
    if hasattr(key, "verifier"):
        verifier = key.verifier(signature, probabalistic_signature_scheme(), hashes.SHA512())
        verifier.update(data)
        verifier.verify()
    else:
        key.verify(signature, data, probabalistic_signature_scheme(), hashes.SHA512())

def verify_file(key, signature, path):
    if hasattr(key, "verifier"):
        context = key.verifier(signature, probabalistic_signature_scheme(), hashes.SHA512())
        with open(path, "rb") as source:
            while True:
                chunk = source.read(BLOCK_SIZE)
                if not chunk:
                    break
                context.update(chunk)
        context.verify()
    else:
        from cryptography.hazmat.primitives.asymmetric import utils
        context = hashes.Hash(hashes.SHA512(), backend=default_backend())
        with open(path, "rb") as source:
            while True:
                chunk = source.read(BLOCK_SIZE)
                if not chunk:
                    break
                context.update(chunk)
        key.verify(signature, context.finalize(), probabalistic_signature_scheme(),
                   utils.Prehashed(hashes.SHA512()))


def public_pem(key):
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )


def public_der(key):
    return key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )


def key_fingerprint(key):
    # Public-key SHA-256 fingerprint is DIFFERENT from the file SHA-512 digest.
    return hashlib.sha256(public_der(key)).hexdigest()


def load_public(pem):
    key = serialization.load_pem_public_key(pem, backend=default_backend())
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size not in SUPPORTED_RSA_KEY_SIZES:
        raise ValueError("Expected an RSA public key with a supported key size.")
    return key


def load_key_pair(role, key_dir, password):
    return load_or_create_key_pair(role, key_dir, password)


def encrypt_message(connection, key, direction, sequence, plaintext):
    # A new key is used for every connection. Direction + sequence yields a
    # unique 12-byte nonce for EACH message under that session key.
    nonce = direction + struct.pack("!Q", sequence)
    encryptor = Cipher(
        algorithms.AES(key), modes.GCM(nonce), backend=default_backend()
    ).encryptor()
    encryptor.authenticate_additional_data(b"RSA-AES-DOWNLOAD-1" + nonce)
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    send_frame(connection, nonce + ciphertext + encryptor.tag)


def decrypt_message(connection, key, direction, sequence, on_arrival=None):
    packet = receive_frame(connection)
    arrival = Time.time()  # Timestamp immediately after the full frame arrives.
    nonce = direction + struct.pack("!Q", sequence)
    if len(packet) < 29 or packet[:12] != nonce:
        raise ValueError("Invalid nonce or out-of-order encrypted message.")
    decryptor = Cipher(
        algorithms.AES(key), modes.GCM(nonce, packet[-16:]),
        backend=default_backend()
    ).decryptor()
    decryptor.authenticate_additional_data(b"RSA-AES-DOWNLOAD-1" + nonce)
    plaintext = decryptor.update(packet[12:-16]) + decryptor.finalize()
    if on_arrival is not None:
        on_arrival(arrival, packet, plaintext)
    return plaintext


def save_received_public_key(pem, role, peer):
    """Save the exact received PEM in a unique per-connection file."""
    import tempfile
    folder = os.path.join(PATH, "received_public_keys")
    os.makedirs(folder, exist_ok=True)
    address = peer[0].replace(":", "_").replace("%", "_")
    prefix = "{}_{}_{}_{}_".format(
        role, address, peer[1], Time.datetime().replace(" ", "_").replace(":", "-"))
    descriptor, path = tempfile.mkstemp(prefix=prefix, suffix="_public_key.pem", dir=folder)
    try:
        with os.fdopen(descriptor, "wb") as target:
            target.write(pem)
    except Exception:
        if os.path.exists(path):
            os.remove(path)
        raise
    return path


def safe_filename(name):
    # Serve a filename only, never an arbitrary filesystem path.
    if (not isinstance(name, str) or not name or name in (".", "..") or
            "/" in name or "\\" in name or "\x00" in name):
        raise ValueError("Enter a filename without a folder or path.")
    return name

""" specific to server infrastucture """

def hash_file(source):
    digest = hashlib.sha512()
    size = 0
    while True:
        block = source.read(BLOCK_SIZE)
        if not block:
            break
        digest.update(block)
        size += len(block)
    source.seek(0)
    return digest.digest(), size

"""part of activity 3"""
def _integrity_files():
    files = {}
    for entry in os.scandir(PATH):
        if entry.is_file(follow_symlinks=False):
            name = entry.name
            if (name == os.path.basename(INTEGRITY_MANIFEST) or
                    name.lower().endswith((".pem", ".key")) or
                    (name.startswith("debug_") and name.endswith(".log")) or
                    (name.startswith("integrity_") and name.endswith(".tmp"))):
                continue
            files[name] = entry.path
        elif entry.name == "uploads" and entry.is_dir(follow_symlinks=False):
            for upload in os.scandir(entry.path):
                if (upload.is_file(follow_symlinks=False) and
                        not ((upload.name.startswith("upload_") or
                              upload.name.startswith("integrity_")) and
                             upload.name.endswith(".tmp"))):
                    files[os.path.join("uploads", upload.name)] = upload.path
    return files


def _load_integrity_manifest():
    if not os.path.exists(INTEGRITY_MANIFEST):
        return {}

    with open(INTEGRITY_MANIFEST, "r", encoding="utf-8") as manifest_file:
        manifest = json.load(manifest_file)
    if not isinstance(manifest, dict):
        raise ValueError("Integrity checksum manifest must be a JSON object.")

    for name, checksum in manifest.items():
        if not isinstance(name, str) or not isinstance(checksum, str) or len(checksum) != 128:
            raise ValueError("Integrity checksum manifest contains an invalid entry.")
        try:
            int(checksum, 16)
        except ValueError:
            raise ValueError("Integrity checksum manifest contains an invalid SHA-512 checksum.")
    return manifest


def _save_integrity_manifest(manifest):
    descriptor, temporary_path = tempfile.mkstemp(
        prefix="integrity_", suffix=".tmp", dir=PATH
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as manifest_file:
            json.dump(manifest, manifest_file, indent=2, sort_keys=True)
            manifest_file.write("\n")
        os.replace(temporary_path, INTEGRITY_MANIFEST)
    except Exception:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)
        raise


def record_file_integrity(name, path, checksum=None):
    if checksum is None:
        with open(path, "rb") as source:
            checksum, _ = hash_file(source)
        checksum = checksum.hex()

    with integrity_manifest_lock:
        manifest = _load_integrity_manifest()
        expected_checksum = manifest.get(name)
        if expected_checksum is None:
            manifest[name] = checksum
            _save_integrity_manifest(manifest)
            log("[INTEGRITY]", "Recorded initial SHA-512 for {}.".format(name))
        elif checksum != expected_checksum:
            log("[INTEGRITY]", "ALERT: SHA-512 mismatch for {}.".format(name))


def check_file_integrity():
    files = _integrity_files()
    checksums = {}

    for name, path in files.items():
        try:
            with open(path, "rb") as source:
                checksum, _ = hash_file(source)
        except OSError as error:
            log("[INTEGRITY]", "Could not check {}: {}".format(name, error))
            continue
        checksums[name] = checksum.hex()

    with integrity_manifest_lock:
        manifest = _load_integrity_manifest()
        changed = False
        for name, current_checksum in checksums.items():
            expected_checksum = manifest.get(name)
            if expected_checksum is None:
                manifest[name] = current_checksum
                changed = True
                log("[INTEGRITY]", "Recorded initial SHA-512 for {}.".format(name))
            elif current_checksum != expected_checksum:
                log("[INTEGRITY]", "ALERT: SHA-512 mismatch for {}.".format(name))

        for name in manifest:
            if name not in files:
                log("[INTEGRITY]", "ALERT: Tracked file is missing: {}.".format(name))

        if changed:
            _save_integrity_manifest(manifest)


def _integrity_monitor():
    while True:
        time.sleep(INTEGRITY_CHECK_INTERVAL_SECONDS)
        try:
            check_file_integrity()
        except Exception as error:
            log("[INTEGRITY]", "Integrity scan failed: {}".format(error))
"""end of activity 3"""

def open_requested_file(name):
    safe_filename(name)
    # Never offer PEM/key files containing the server private key.
    if (name.lower().endswith((".pem", ".key")) or
            name.lower() == os.path.basename(INTEGRITY_MANIFEST).lower()):
        raise ValueError("Internal server files are not available for download.")
    path = os.path.realpath(os.path.join(PATH, name))
    if os.path.dirname(path) != os.path.realpath(PATH):
        raise ValueError("File is outside the server folder.")
    if path.lower().endswith((".pem", ".key")):
        raise ValueError("Key files are not available for download.")
    if not os.path.isfile(path):
        raise ValueError("Requested file does not exist in the server folder.")
    source = open(path, "rb")
    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
        source.close()
        raise ValueError("Only regular files can be downloaded.")
    return source


def handle_client(connection, address, server_private, server_public):
    local = connection.getsockname()
    label = "[SERVER {}:{} -> CLIENT {}:{}]".format(
        local[0], local[1], address[0], address[1]
    )
    session_key = None
    sequence = 0
    secure_ready = False
    try:
        connection.settimeout(120)
        log(label, "Connection accepted.")
        hello = parse_json(receive_frame(connection))
        if hello.get("type") == "UPLOAD":
            receive_upload(
                connection, server_private, os.path.join(PATH, "uploads"), hello
            )
            return
        if hello.get("type") != "CLIENT_PUBLIC_KEY" or hello.get("version") != 1:
            raise ValueError("Invalid public-key handshake.")
        client_pem = hello["pem"].encode("ascii")
        client_public = load_public(client_pem)
        saved_key = save_received_public_key(client_pem, "client", connection.getpeername())
        log(label, "Received client public key saved: " + saved_key)
        log(label, "Client public key SHA-256: " + key_fingerprint(client_public))

        # Step 1: respond with server_public_key.pem contents, never private.
        send_frame(connection, json_bytes({
            "type": "SERVER_PUBLIC_KEY", "version": 1,
            "pem": public_pem(server_public).decode("ascii")
        }))

        # Step 2: FRESH AES-256 key for this connection, encrypted with the
        # client's RSA public key. No pre-shared AES key is used here.
        session_key = os.urandom(32)
        wrapped = client_public.encrypt(session_key, oaep())
        proof_data = (b"SESSION1" + wrapped +
                      public_der(client_public) + public_der(server_public))
        proof = rsa_sign(server_private, proof_data)
        send_frame(connection, json_bytes({
            "type": "SESSION_KEY", "wrapped_key": b64(wrapped),
            "signature": b64(proof)
        }))
        secure_ready = True
        log(label, "Fresh AES-256 session key wrapped with client RSA key.")

        # Step 3: request is itself protected with the new AES key.
        request = decrypt_message(connection, session_key, b"C2S!", 0)
        if request[:1] != b"R":
            raise ValueError("Expected a filename request.")
        name = safe_filename(parse_json(request[1:]).get("filename"))
        with open_requested_file(name) as source:
            file_digest, size = hash_file(source)
            """activity 3"""
            record_file_integrity(name, source.name, file_digest.hex())
            fingerprint = file_digest.hex()
            log(label, "BEFORE SENDING file SHA-512: " + fingerprint)
            encrypt_message(connection, session_key, b"S2C!", sequence,
                            b"M" + json_bytes({
                                "filename": name, "size": size,
                                "block_size": BLOCK_SIZE,
                                "sha512": fingerprint
                            }))
            sequence += 1
            digest_check = hashlib.sha512()
            file_signer = FileSigner(server_private)
            sent = 0
            blocks = 0
            while True:
                data = source.read(BLOCK_SIZE)
                if not data:
                    break
                digest_check.update(data)
                file_signer.update(data)
                sent += len(data)
                # D marks a file-data block INSIDE the authenticated payload.
                encrypt_message(connection, session_key, b"S2C!", sequence, b"D" + data)
                sequence += 1
                blocks += 1
            if sent != size or digest_check.digest() != file_digest:
                raise ValueError("File changed during transfer; download rejected.")

            # Step 4: sign the original file bytes streamed above using SHA-512.
            signature = file_signer.finalize()
            encrypt_message(connection, session_key, b"S2C!", sequence,
                            b"F" + json_bytes({
                                "blocks": blocks, "size": sent,
                                "signature": b64(signature)
                            }))
            sequence += 1
            log(label, "Sent {} bytes in {} encrypted data blocks.".format(sent, blocks))
            # Client confirms only after signature verification and saving.
            answer = decrypt_message(connection, session_key, b"C2S!", 1)
            if answer[:1] != b"A":
                raise ValueError("Expected client acknowledgement.")
            log(label, "Client result: " + answer[1:].decode("utf-8"))
    except Exception as error:
        log(label, "Session ended: {}".format(error))
        try:
            # Do not reuse a nonce for an error after a partial network send.
            if secure_ready and not isinstance(error, OSError):
                encrypt_message(connection, session_key, b"S2C!", sequence,
                                b"E" + json_bytes({"message": str(error)}))
            elif not secure_ready:
                send_frame(connection, json_bytes({"type": "ERROR", "message": str(error)}))
        except Exception:
            pass
    finally:
        connection.close()


def Initialize_server(host, port, key_dir, key_password=None):
    if key_password is None:
        key_password = getpass.getpass("Server private-key passphrase: ")
    private, public = load_key_pair("server", key_dir, key_password)
    """activity 3"""
    check_file_integrity()
    threading.Thread(target=_integrity_monitor, daemon=True).start()
    """activity 3"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(LISTEN_BACKLOG)
        log("[SERVER {}:{}]".format(*listener.getsockname()),
            "Listening on all configured IPv4 interfaces.")
        log("[SERVER]", "Trusted public-key fingerprint SHA-256: " + key_fingerprint(public))
        log("[SERVER]", "Download folder: " + PATH)
        try:
            while True:
                connection, address = listener.accept()
                try:
                    worker = threading.Thread(
                        target=handle_client, args=(connection, address, private, public)
                    )
                    worker.start()
                except Exception:
                    connection.close()
                    raise
        except KeyboardInterrupt:
            log("[SERVER]", "Stopped accepting connections; workers finish or time out.")


def Startserver():
    #Allows it to be run through commands line
    debugger.debugwrite("Starting server")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--Host", default=HOST)
    parser.add_argument("--Port", type=int, default=PORT)
    parser.add_argument("--Key_directory", default=PATH)
    args = parser.parse_args()
    try:
        Initialize_server(args.Host, args.Port, args.Key_directory)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, "Server failed: {}\n".format(error))
        debugger.debugwrite("Server failed: {}\n".format(error))

def main():
    debugger.debuglibrary()
    print(colors.reset + "Welcome to the Secure Application server")
    Startserver()

if __name__ == "__main__":
    main()