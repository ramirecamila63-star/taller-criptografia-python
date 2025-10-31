from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os
import time

def cifrar_cbc(texto):
    """Cifrado usando modo CBC"""
    key = os.urandom(32)
    iv = os.urandom(16)
    
    plaintext = texto.encode('utf-8')
    
    # Padding manual para CBC
    pad = 16 - len(plaintext) % 16
    padded_plaintext = plaintext + bytes([pad] * pad)
    
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    
    return ciphertext, key, iv

def cifrar_gcm(texto):
    """Cifrado usando modo GCM (con autenticación)"""
    key = os.urandom(32)
    nonce = os.urandom(12)  # GCM usa nonce en lugar de IV
    
    plaintext = texto.encode('utf-8')
    
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    
    return ciphertext, encryptor.tag, key, nonce

# Probar ambos modos
texto_ejemplo = "Mensaje secreto para comparar modos de cifrado"

print("COMPARACIÓN: CBC vs GCM")
print("=" * 50)

# CBC
ciphertext_cbc, key_cbc, iv_cbc = cifrar_cbc(texto_ejemplo)
print("CBC:")
print(f"  Texto cifrado: {ciphertext_cbc.hex()[:50]}...")
print(f"  Longitud cifrado: {len(ciphertext_cbc)} bytes")

# GCM  
ciphertext_gcm, tag_gcm, key_gcm, nonce_gcm = cifrar_gcm(texto_ejemplo)
print("\nGCM:")
print(f"  Texto cifrado: {ciphertext_gcm.hex()[:50]}...")
print(f"  Longitud cifrado: {len(ciphertext_gcm)} bytes")
print(f"  Tag autenticación: {tag_gcm.hex()[:30]}...")

# Descifrado GCM
print("\nDESCIFRADO GCM:")
cipher = Cipher(algorithms.AES(key_gcm), modes.GCM(nonce_gcm, tag_gcm))
decryptor = cipher.decryptor()
decrypted_gcm = decryptor.update(ciphertext_gcm) + decryptor.finalize()
print(f"  Texto descifrado: {decrypted_gcm.decode('utf-8')}")

# Intentar manipular el cifrado (ataque)
print("\nPRUEBA DE AUTENTICACIÓN GCM:")
try:
    # Modificar el ciphertext
    ciphertext_modificado = bytearray(ciphertext_gcm)
    ciphertext_modificado[10] ^= 0x01  # Cambiar un bit
    
    cipher = Cipher(algorithms.AES(key_gcm), modes.GCM(nonce_gcm, tag_gcm))
    decryptor = cipher.decryptor()
    decryptor.update(bytes(ciphertext_modificado)) + decryptor.finalize()
    print("  ERROR: Debería haber fallado!")
except Exception as e:
    print(f"  ✓ Correcto: Autenticación falló - {type(e).__name__}")