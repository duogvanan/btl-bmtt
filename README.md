
## Giới thiệu

Đề tài:

**End-to-End Secure Text Chat v2 – Ứng dụng bảo mật tin nhắn văn bản với mã hóa AES và xác thực RSA**

Hệ thống sử dụng:

- AES-256-GCM
- RSA-2048 OAEP
- RSA-PSS Digital Signature
- PBKDF2 + Salt
- SQLite

để đảm bảo:

- Confidentiality
- Integrity
- Authentication
- Replay Protection

---

## Cấu trúc chương trình

```text
client.py
server.py
auth_protocol.py
database.py

crypto/
    aes_gcm.py
    rsa_oaep.py
    signature.py

keys/
```

---

## Yêu cầu

Python 3.11+

### Cài thư viện

```bash
pip install cryptography
```

---

## Chạy Server

```bash
python server.py
```

---

## Chạy Client

```bash
python client.py
```

Mở hai cửa sổ terminal để chạy hai client.

---

## Các chức năng

✔ Register

✔ Login

✔ Get Public Key

✔ End-to-End Encryption

✔ RSA Digital Signature

✔ Replay Detection

---

## Thuật toán sử dụng

AES-256-GCM

- Mã hóa dữ liệu

RSA-OAEP

- Trao đổi khóa AES

RSA-PSS

- Xác thực người gửi

PBKDF2 + Salt

- Bảo vệ mật khẩu

---

## Cách sử dụng

1. Khởi động Server

2. Register tài khoản

3. Login

4. Gửi tin nhắn

5. Người nhận giải mã

---

## Demo

Alice

↓

AES Encrypt

↓

RSA Encrypt AES Key

↓

RSA Signature

↓

Server

↓

Bob

↓

RSA Verify

↓

RSA Decrypt AES Key

↓

AES Decrypt

---

## Tác giả

Nhóm 9
