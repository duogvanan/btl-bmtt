import time

from crypto.aes_gcm import AESGCMCipher
from crypto.rsa_oaep import RSAOAEP
from crypto.signature import RSASignature

print("="*60)
print("SECURE CHAT BENCHMARK")
print("="*60)

# Load key
private_key = RSAOAEP.load_private_key("keys/alice_private.pem")
public_key = RSAOAEP.load_public_key("keys/alice_public.pem")

message = "Hello Secure Chat!" * 20
message = message.encode()

# =========================
# AES
# =========================

N = 1000

aes_key = AESGCMCipher.generate_key()

start = time.perf_counter()

for i in range(N):
    nonce, ciphertext = AESGCMCipher.encrypt(aes_key, message)

aes_encrypt = (time.perf_counter()-start)/N*1000

start = time.perf_counter()

for i in range(N):
    AESGCMCipher.decrypt(aes_key, nonce, ciphertext)

aes_decrypt = (time.perf_counter()-start)/N*1000

# =========================
# RSA Encrypt
# =========================

start = time.perf_counter()

for i in range(100):
    encrypted_key = RSAOAEP.encrypt(public_key, aes_key)

rsa_encrypt = (time.perf_counter()-start)/100*1000

# =========================
# RSA Decrypt
# =========================

start = time.perf_counter()

for i in range(100):
    RSAOAEP.decrypt(private_key, encrypted_key)

rsa_decrypt = (time.perf_counter()-start)/100*1000

# =========================
# Signature
# =========================

start = time.perf_counter()

for i in range(100):
    signature = RSASignature.sign(private_key, ciphertext)

sign_time = (time.perf_counter()-start)/100*1000

# =========================
# Verify
# =========================

start = time.perf_counter()

for i in range(100):
    RSASignature.verify(public_key, ciphertext, signature)

verify_time = (time.perf_counter()-start)/100*1000

print()

print("AES Encrypt : %.3f ms" % aes_encrypt)
print("AES Decrypt : %.3f ms" % aes_decrypt)
print("RSA Encrypt : %.3f ms" % rsa_encrypt)
print("RSA Decrypt : %.3f ms" % rsa_decrypt)
print("RSA Sign    : %.3f ms" % sign_time)
print("RSA Verify  : %.3f ms" % verify_time)

print()

print("Ciphertext Length :", len(ciphertext), "Bytes")
print("Encrypted AES Key :", len(encrypted_key), "Bytes")
print("Signature Length  :", len(signature), "Bytes")