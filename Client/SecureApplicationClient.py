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
print_lock = threading.Lock()


def upload_file(server_ip,port,file_path,key_dir,server_public_path,client_id,key_password):
    """Encrypt, sign and upload a file to the server."""
    debugger.debugwrite("Uploading file: {}".format(file_path))
    source_path = os.path.join(PATH, file_path)
    # Load the client's own RSA key pair.
    client_private, client_public = load_key_pair(
        "client", key_dir, key_password
    )

    # Load the server public key from a trusted, pre-distributed file.
    with open(server_public_path, "rb") as key_file:
        server_public = load_public(key_file.read())

    if not os.path.isfile(source_path):
        raise ValueError("File does not exist: {}".format(file_path)) 

    filename = safe_filename(os.path.basename(file_path))
    file_size = os.path.getsize(source_path)

    if file_size > MAX_UPLOAD_SIZE:
        raise ValueError("File is larger than the permitted upload size.")

    # 1. Generate a fresh AES-256 key for this upload.
    session_key = os.urandom(32)
    aes = AESGCM(session_key)

    # 2. Wrap the AES key using the server's RSA public key.
    wrapped_key = server_public.encrypt(session_key, oaep())

    # 3. Sign the ORIGINAL file using the client's RSA private key.
    signer = FileSigner(client_private)

    with open(source_path, "rb") as source:
        while True:
            chunk = source.read(BLOCK_SIZE)
            if not chunk:
                break
            signer.update(chunk)

    signature = signer.finalize()

    # 4. Generate a unique nonce prefix for this upload.
    nonce_prefix = os.urandom(4)

    # 5. Connect and send the upload header.
    with socket.create_connection(
        (server_ip, port), timeout=120
    ) as connection:

        send_frame(connection, json_bytes({
            "type": "UPLOAD",
            "client_id": client_id,
            "filename": filename,
            "size": file_size,
            "wrapped_key": b64(wrapped_key),
            "signature": b64(signature),
            "nonce_prefix": b64(nonce_prefix)
        }))

        # 6. Encrypt and send the file in chunks.
        sequence = 0

        with open(source_path, "rb") as source:
            while True:
                chunk = source.read(BLOCK_SIZE)

                if not chunk:
                    break

                nonce = nonce_prefix + struct.pack("!Q", sequence)

                aad = (
                    b"UPLOAD1"
                    + client_id.encode("utf-8")
                    + struct.pack("!Q", sequence)
                )

                encrypted_chunk = aes.encrypt(
                    nonce, chunk, aad
                )

                send_frame(connection, encrypted_chunk)
                sequence += 1

        # 7. Receive the server's acceptance or rejection.
        response = parse_json(receive_frame(connection))

        if response.get("status") != "success":
            raise ValueError(
                "Server rejected upload: "
                + response.get("message", "Unknown error")
            )

        print("Upload successful.")
        print("Server saved:", response.get("filename"))

        return response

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
    arrival = time.time()  # Timestamp immediately after the full frame arrives.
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

def download(server_ip, port, filename, key_dir, output_dir, expected_fingerprint=None,
             key_password=None):
    if key_password is None:
        key_password = getpass.getpass("Client private-key passphrase: ")
    private, public = load_key_pair("client", key_dir, key_password)
    os.makedirs(output_dir, exist_ok=True)
    temporary_path = None
    final_path = None
    created_final = False
    try:
        with socket.create_connection((server_ip, port), timeout=120) as connection:
            local = connection.getsockname()
            peer = connection.getpeername()
            outgoing = "[CLIENT {}:{} -> SERVER {}:{}]".format(
                local[0], local[1], peer[0], peer[1])
            incoming = "[SERVER {}:{} -> CLIENT {}:{}]".format(
                peer[0], peer[1], local[0], local[1])
            print(outgoing + " Sending client_public_key.pem contents.")
            send_frame(connection, json_bytes({
                "type": "CLIENT_PUBLIC_KEY", "version": 1,
                "pem": public_pem(public).decode("ascii")
            }))
            reply = parse_json(receive_frame(connection))
            if reply.get("type") != "SERVER_PUBLIC_KEY" or reply.get("version") != 1:
                raise ValueError("Server rejected key exchange: " + str(reply.get("message")))
            server_pem = reply["pem"].encode("ascii")
            server_public = load_public(server_pem)
            actual_fingerprint = key_fingerprint(server_public)
            print(incoming + " Server public key SHA-256: " + actual_fingerprint)
            if expected_fingerprint:
                expected = expected_fingerprint.lower().replace(":", "").strip()
                if actual_fingerprint != expected:
                    raise ValueError("SERVER PUBLIC KEY FINGERPRINT MISMATCH.")
                print(incoming + " Server key matches the separately trusted fingerprint.")
            else:
                print(incoming + " Server key is not pinned; exchange alone does not verify identity.")

            saved_key = save_received_public_key(server_pem, "server", peer)
            print(incoming + " Received server public key saved: " + saved_key)

            key_reply = parse_json(receive_frame(connection))
            if key_reply.get("type") != "SESSION_KEY":
                raise ValueError(
                    "Expected SESSION_KEY; received {!r}. Server explanation: {}".format(
                        key_reply.get("type"),
                        key_reply.get("message", "No explanation provided.")))
            wrapped = unb64(key_reply["wrapped_key"])
            proof = unb64(key_reply["signature"])
            proof_data = b"SESSION1" + wrapped + public_der(public) + public_der(server_public)
            rsa_verify(server_public, proof, proof_data)
            # Only the CLIENT PRIVATE key can recover this 32-byte AES key.
            session_key = private.decrypt(wrapped, oaep())
            if len(session_key) != 32:
                raise ValueError("Expected a 256-bit AES key.")
            print(incoming + " Fresh AES-256 session key recovered using client private key.")

            choice = input("1. upload file \n2. download file: \nEnter choice (1 or 2): ").strip()
            if choice == "1":
                print("File input directory: {}".format(PATH))
                print("files in directory: {}".format(os.listdir(PATH)))
                filename = safe_filename(input("Filename to upload: ").strip())
                upload_file(
                    server_ip, port, filename, key_dir, saved_key, "client01",
                    key_password
                )
                return
            elif choice == "2":
                name = safe_filename(filename or input("Filename to download: ").strip())
                stem, extension = os.path.splitext(name)
                timestamp = Time.datetime().replace(" ", "_").replace(":", "-")
                # Random suffix also separates simultaneous downloads to one folder.
                saved_name = "{}_{}_{}{}".format(stem, timestamp, os.urandom(4).hex(), extension)
                final_path = os.path.join(output_dir, saved_name)
                if os.path.exists(final_path):
                    raise ValueError("Destination exists; use another output folder to avoid overwriting.")
                # Key exchange and time spent typing are excluded from this timer.
                started = time.perf_counter()
                encrypt_message(connection, session_key, b"C2S!", 0,
                                b"R" + json_bytes({"filename": name}))
                sequence = 0
                metadata = decrypt_message(connection, session_key, b"S2C!", sequence)
                sequence += 1
                if metadata[:1] == b"E":
                    raise ValueError(parse_json(metadata[1:])["message"])
                if metadata[:1] != b"M":
                    raise ValueError("Expected file metadata.")
                meta = parse_json(metadata[1:])
                if (meta.get("filename") != name or
                        type(meta.get("size")) is not int or meta["size"] < 0 or
                        meta.get("block_size") != BLOCK_SIZE):
                    raise ValueError("Invalid file metadata.")
                size = meta["size"]
                print(incoming + " Downloading {} ({} bytes).".format(name, size))
                digest = hashlib.sha512()
                byte_count = 0
                block_count = 0
            else:
                raise ValueError("Invalid choice. Please enter 1 or 2.")

            def display_block(arrival, packet, plaintext):
                # Show each authenticated DATA frame, not metadata or controls.
                # Base64 is the EXACT received nonce+ciphertext+tag, represented
                # as text. It is not additional encryption.
                if plaintext[:1] == b"D":
                    print("{} BLOCK {} | arrived {} | encrypted frame {} bytes\n{}".format(
                        incoming, block_count + 1, arrival, len(packet), b64(packet)))

            with tempfile.NamedTemporaryFile(
                    mode="wb", prefix=".unverified_", dir=output_dir, delete=False) as target:
                temporary_path = target.name
                while True:
                    data = decrypt_message(
                        connection, session_key, b"S2C!", sequence, display_block)
                    sequence += 1
                    if data[:1] == b"E":
                        raise ValueError(parse_json(data[1:])["message"])
                    if data[:1] == b"D":
                        chunk = data[1:]
                        expected_size = min(BLOCK_SIZE, size - byte_count)
                        if len(chunk) != expected_size or expected_size <= 0:
                            raise ValueError("Incorrect file block length or excess data.")
                        target.write(chunk)  # Binary mode supports ALL file formats.
                        digest.update(chunk)
                        byte_count += len(chunk)
                        block_count += 1
                        continue
                    if data[:1] != b"F":
                        raise ValueError("Unexpected encrypted message type.")
                    finish = parse_json(data[1:])
                    received_seconds = time.perf_counter() - started
                    if (byte_count != size or finish.get("size") != byte_count or
                            finish.get("blocks") != block_count):
                        raise ValueError("Incomplete file or block-count mismatch.")
                    recovered_digest = digest.digest()
                    fingerprint = digest.hexdigest()
                    print(incoming + " RECEIVED file SHA-512: " + fingerprint)
                    if fingerprint != meta.get("sha512"):
                        raise ValueError("Server/client file fingerprints differ.")
                    # Server PUBLIC key verifies SHA-512 of the recovered file.
                    target.flush()
                    verify_file(server_public, unb64(finish["signature"]),
                                temporary_path)
                    break

            # Only publish the final filename after all cryptographic checks.
            with open(final_path, "xb") as final:
                created_final = True
                with open(temporary_path, "rb") as source:
                    shutil.copyfileobj(source, final, BLOCK_SIZE)
            os.remove(temporary_path)
            temporary_path = None
            total_seconds = time.perf_counter() - started
            message = "VERIFIED and saved {} bytes in {} blocks.".format(byte_count, block_count)
            try:
                encrypt_message(connection, session_key, b"C2S!", 1, b"A" + message.encode("utf-8"))
            except OSError:
                print(outgoing + " Verified locally; acknowledgement could not be delivered.")
            print(incoming + " RSA/SHA-512 digital signature VALID.")
            print(incoming + " Total encrypted file-data blocks received: {}".format(block_count))
            print(incoming + " File bytes downloaded: {}".format(byte_count))
            print(incoming + " Transfer time: {:.6f} seconds.".format(received_seconds))
            print(incoming + " Total download time including verification and saving: {:.6f} seconds.".format(total_seconds))
            print(outgoing + " Saved: " + final_path)
            return {
                "path": final_path, "sha512": fingerprint,
                "blocks": block_count, "bytes": byte_count,
                "transfer_seconds": received_seconds, "total_seconds": total_seconds
            }
    except BaseException:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)
        if created_final and final_path and os.path.exists(final_path):
            os.remove(final_path)
        raise

def Startclient():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default=None)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--file", default=None)
    parser.add_argument("--key-dir", default=PATH)
    parser.add_argument("--output-dir", default=os.path.join(PATH, "downloads"))
    parser.add_argument("--server-fingerprint", default=None,
                        help="Separately verified server public-key SHA-256 fingerprint")
    args = parser.parse_args()
    ip = args.server or input("Server IP [127.0.0.1]: ").strip() or "127.0.0.1"
    try:
        download(ip, args.port, args.file, args.key_dir, args.output_dir, args.server_fingerprint)
    except Exception as error:
        parser.exit(1, "operation failed: {} {}\n".format(type(error).__name__, error))

def main():
    debugger.debuglibrary()
    print(colors.reset + "Welcome to the Secure Application client")
    Startclient()


if __name__ == "__main__":
    main()