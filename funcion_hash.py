from cryptography.hazmat.primitives import hashes

digest = hashes.Hash(hashes.SHA256())
message = b"Mensaje para hashing"
digest.update(message)
hash_value = digest.finalize()

print("Hash (SHA-256):", hash_value.hex())

# Probemos con otro mensaje
digest2 = hashes.Hash(hashes.SHA256())
message2 = b"Mensaje para hashing2"
digest2.update(message2)
hash_value2 = digest2.finalize()

print("Hash mensaje 2 (SHA-256):", hash_value2.hex())