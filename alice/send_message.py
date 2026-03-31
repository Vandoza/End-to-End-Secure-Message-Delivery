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
    aes_encrypt,
    b64e,
    generate_aes_key,
    generate_iv,
    load_private_key,
    load_public_key,
    mask_hex,
    pretty_json,
    rsa_encrypt,
    sha256_text,
    sign_hash,
)

SAMPLES_DIR = BASE_DIR / 'samples'
SAMPLES_DIR.mkdir(exist_ok=True)


def build_payload(plaintext: str, source_ip: str, destination_ip: str):
    alice_private = load_private_key(KEY_DIR / 'alice_private.pem')
    bob_public = load_public_key(KEY_DIR / 'bob_public.pem')

    aes_key = generate_aes_key()
    iv = generate_iv()
    ciphertext = aes_encrypt(plaintext, aes_key, iv)
    encrypted_key = rsa_encrypt(bob_public, aes_key)
    hash_bytes = sha256_text(plaintext)
    signature = sign_hash(alice_private, hash_bytes)

    payload = {
        'source_ip': source_ip,
        'destination_ip': destination_ip,
        'ciphertext': b64e(ciphertext),
        'encrypted_key': b64e(encrypted_key),
        'iv': b64e(iv),
        'hash': b64e(hash_bytes),
        'signature': b64e(signature),
        'hash_algorithm': 'SHA-256',
        'symmetric_algorithm': 'AES-256-CBC',
        'asymmetric_algorithm': 'RSA-OAEP',
        'signature_algorithm': 'RSA-PSS',
    }

    return payload, aes_key, iv, hash_bytes


def send_payload(host: str, port: int, payload: dict):
    payload_bytes = json.dumps(payload).encode('utf-8')
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((host, port))
        s.sendall(payload_bytes)


def main():
    parser = argparse.ArgumentParser(description='Alice - send secure message to Bob')
    parser.add_argument('--bob-host', required=True, help='IP atau hostname Bob')
    parser.add_argument('--port', type=int, default=5000, help='Port Bob')
    parser.add_argument('--source-ip', required=True, help='IP Alice yang ingin ditulis di payload')
    parser.add_argument('--destination-ip', required=True, help='IP Bob yang ingin ditulis di payload')
    parser.add_argument('--message', default='Bob, transfer dana penelitian sebesar 10 juta.', help='Plaintext yang akan dikirim')
    args = parser.parse_args()

    payload, aes_key, iv, hash_bytes = build_payload(args.message, args.source_ip, args.destination_ip)

    print('=== SISI ALICE ===')
    print(f'Plaintext              : {args.message}')
    print(f'AES Key (masked)       : {mask_hex(aes_key)}')
    print(f'IV (masked)            : {mask_hex(iv)}')
    print(f'Hash plaintext         : {hash_bytes.hex()}')
    print('Payload JSON:')
    print(pretty_json(payload))

    sample_path = SAMPLES_DIR / 'sample_payload.json'
    sample_path.write_text(pretty_json(payload), encoding='utf-8')
    print(f'Payload juga disimpan di: {sample_path}')

    send_payload(args.bob_host, args.port, payload)
    print(f'Payload berhasil dikirim ke Bob di {args.bob_host}:{args.port}')


if __name__ == '__main__':
    main()
