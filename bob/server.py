import argparse
import json
import socket
import sys
from pathlib import Path

CURRENT_DIR = Path(__file__).resolve().parent
BASE_DIR = CURRENT_DIR.parent
sys.path.append(str(BASE_DIR))

from shared.crypto_utils import (
    KEY_DIR,
    aes_decrypt,
    b64d,
    load_private_key,
    load_public_key,
    mask_hex,
    rsa_decrypt,
    sha256_text,
    verify_signature,
)


def process_payload(payload: dict):
    bob_private = load_private_key(KEY_DIR / 'bob_private.pem')
    alice_public = load_public_key(KEY_DIR / 'alice_public.pem')

    ciphertext = b64d(payload['ciphertext'])
    encrypted_key = b64d(payload['encrypted_key'])
    iv = b64d(payload['iv'])
    received_hash = b64d(payload['hash'])
    signature = b64d(payload['signature'])

    aes_key = rsa_decrypt(bob_private, encrypted_key)
    plaintext = aes_decrypt(ciphertext, aes_key, iv)
    local_hash = sha256_text(plaintext)

    hash_valid = local_hash == received_hash
    signature_valid = verify_signature(alice_public, signature, received_hash)

    print('=== SISI BOB ===')
    print(f"Source IP              : {payload.get('source_ip')}")
    print(f"Destination IP         : {payload.get('destination_ip')}")
    print(f"AES Key hasil decrypt  : {mask_hex(aes_key)}")
    print(f"IV                     : {mask_hex(iv)}")
    print(f"Plaintext hasil decrypt: {plaintext}")
    print(f"Hash dari payload      : {received_hash.hex()}")
    print(f"Hash lokal             : {local_hash.hex()}")
    print(f"Verifikasi hash        : {'VALID' if hash_valid else 'TIDAK VALID'}")
    print(f"Verifikasi signature   : {'VALID' if signature_valid else 'TIDAK VALID'}")

    if hash_valid and signature_valid:
        print('Kesimpulan: pesan berhasil didekripsi, integritas terjaga, dan benar berasal dari Alice.')
    else:
        print('Kesimpulan: pesan bermasalah atau tidak terverifikasi.')


def main():
    parser = argparse.ArgumentParser(description='Bob - receive secure message from Alice')
    parser.add_argument('--host', default='0.0.0.0', help='Host bind untuk Bob')
    parser.add_argument('--port', type=int, default=5000, help='Port bind untuk Bob')
    args = parser.parse_args()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind((args.host, args.port))
        server.listen(1)
        print(f'Bob listening on {args.host}:{args.port}')
        conn, addr = server.accept()
        with conn:
            print(f'Koneksi diterima dari {addr[0]}:{addr[1]}')
            data = b''
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk

    payload = json.loads(data.decode('utf-8'))
    process_payload(payload)


if __name__ == '__main__':
    main()
