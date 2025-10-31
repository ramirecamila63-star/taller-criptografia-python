from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os

def cifrar_con_padding(texto):
    key = os.urandom(32)
    iv = os.urandom(16)
    
    plaintext = texto.encode('utf-8')
    print(f"Texto original: '{texto}'")
    print(f"Longitud original: {len(plaintext)} bytes")
    
    # Mostrar el padding necesario
    pad = 16 - len(plaintext) % 16
    print(f"Bytes de padding necesarios: {pad}")
    
    # Aplicar padding
    padded_plaintext = plaintext + bytes([pad] * pad)
    print(f"Longitud con padding: {len(padded_plaintext)} bytes")
    print(f"Bytes de padding añadidos: {list(padded_plaintext[-pad:])}")
    
    # Cifrar
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    
    # Descifrar
    decryptor = cipher.decryptor()
    decrypted_padded = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Remover padding
    pad_byte = decrypted_padded[-1]
    decrypted = decrypted_padded[:-pad_byte]
    
    print(f"Texto descifrado: '{decrypted.decode('utf-8')}'")
    print("-" * 50)
    return len(plaintext), pad

# Probar con diferentes longitudes
longitudes = [
    "Hola",                    # 4 bytes
    "Hola Mundo",              # 10 bytes  
    "Hola Mundo Python",       # 16 bytes (múltiplo de 16)
    "Hola Mundo Python AES",   # 21 bytes
    "A" * 15,                  # 15 bytes
    "A" * 17,                  # 17 bytes
    "Este es un texto más largo para observar cómo funciona el padding en AES"  # 69 bytes
]

print("EXPERIMENTO CON PADDING AES-CBC")
print("=" * 50)

resultados = []
for texto in longitudes:
    longitud, padding = cifrar_con_padding(texto)
    resultados.append((longitud, padding))

print("\nRESUMEN:")
print("Longitud | Padding | Total")
print("-" * 25)
for long, pad in resultados:
    print(f"{long:8} | {pad:7} | {long + pad:5}")