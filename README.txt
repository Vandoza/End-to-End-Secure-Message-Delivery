END-TO-END SECURE MESSAGE DELIVERY

Struktur:
- generate_keys.py          -> generate pasangan RSA key Alice dan Bob
- alice/send_message.py     -> Alice membuat payload lalu kirim ke Bob
- bob/server.py             -> Bob menerima payload, decrypt, verifikasi hash dan signature
- shared/crypto_utils.py    -> fungsi kriptografi bersama
- samples/sample_payload.json -> contoh payload hasil kirim

ALGORITMA YANG DIGUNAKAN
- Symmetric Encryption : AES-256-CBC
- Asymmetric Encryption: RSA-OAEP 2048-bit
- Hash                : SHA-256
- Digital Signature   : RSA-PSS + SHA-256
- Komunikasi          : TCP socket

PERSIAPAN
1. Install Python 3
2. Install dependency:
   pip install -r requirements.txt

LANGKAH MENJALANKAN
A. Generate key terlebih dahulu
   python generate_keys.py

B. Jalankan Bob di device penerima
   cd bob
   python server.py --host 0.0.0.0 --port 5000

C. Jalankan Alice di device pengirim
   cd alice
   python send_message.py --bob-host IP_BOB --port 5000 --source-ip IP_ALICE --destination-ip IP_BOB

CONTOH
1. Bob (di komputer):
   python server.py --host 0.0.0.0 --port 5000

2. Alice (di laptop):
   python send_message.py --bob-host 192.168.1.20 --port 5000 --source-ip 192.168.1.10 --destination-ip 192.168.1.20

CATATAN
- Jika kedua device satu Wi-Fi/LAN, pastikan firewall tidak memblokir port 5000.
- Source IP dan destination IP di payload diisi manual lewat argumen agar mudah ditampilkan di laporan.
- Kunci simetris yang ditampilkan ke console hanya disamarkan sebagian agar cocok untuk laporan.
- File payload juga disimpan ke samples/sample_payload.json.