from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

BASE_DIR = Path(__file__).resolve().parent
KEY_DIR = BASE_DIR / 'keys'
KEY_DIR.mkdir(exist_ok=True)


def save_private_key(path: Path, private_key):
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem)


def save_public_key(path: Path, public_key):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.write_bytes(pem)


def generate_pair(name: str):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_path = KEY_DIR / f'{name}_private.pem'
    public_path = KEY_DIR / f'{name}_public.pem'

    save_private_key(private_path, private_key)
    save_public_key(public_path, public_key)

    print(f'Key pair {name} berhasil dibuat:')
    print(f'- {private_path}')
    print(f'- {public_path}')


if __name__ == '__main__':
    generate_pair('alice')
    generate_pair('bob')
