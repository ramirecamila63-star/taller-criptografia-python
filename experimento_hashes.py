from cryptography.hazmat.primitives import hashes

def calcular_hash(data, algoritmo=hashes.SHA256()):
    """Calcula el hash de los datos"""
    digest = hashes.Hash(algoritmo)
    digest.update(data)
    return digest.finalize()

def experimento_hashes_basico():
    """Experimento básico con hashes"""
    print("EXPERIMENTO CON FUNCIONES HASH")
    print("=" * 60)
    
    # Diferentes mensajes
    mensajes = [
        b"Hello World",
        b"hello world",  # Solo cambia mayúscula
        b"Hello World!",  # Solo añade exclamación
        b"Hola Mundo",
        b"A" * 100,  # Mensaje largo
        b"",  # Mensaje vacío
    ]
    
    print("Comparación SHA-256:")
    print("-" * 60)
    
    hashes_calculados = []
    for i, mensaje in enumerate(mensajes):
        hash_val = calcular_hash(mensaje)
        hashes_calculados.append(hash_val)
        
        print(f"Mensaje {i+1}: '{mensaje.decode('utf-8') if mensaje else '[vacío]'}'")
        print(f"Longitud: {len(mensaje)} bytes")
        print(f"Hash SHA-256: {hash_val.hex()}")
        print()
    
    # Verificar colisiones
    print("BÚSQUEDA DE COLISIONES:")
    print("-" * 60)
    
    for i in range(len(hashes_calculados)):
        for j in range(i + 1, len(hashes_calculados)):
            if hashes_calculados[i] == hashes_calculados[j]:
                print(f"¡COLISIÓN ENCONTRADA! Mensajes {i+1} y {j+1}")
            else:
                print(f"Mensajes {i+1} y {j+1}: Hashes diferentes ✓")

def demostrar_propiedades_hash():
    """Demuestra propiedades de las funciones hash"""
    print("\nPROPIEDADES DE LAS FUNCIONES HASH")
    print("=" * 60)
    
    # 1. Determinismo
    mensaje = b"Mismo mensaje"
    hash1 = calcular_hash(mensaje)
    hash2 = calcular_hash(mensaje)
    print("1. DETERMINISMO:")
    print(f"   Hash 1: {hash1.hex()[:30]}...")
    print(f"   Hash 2: {hash2.hex()[:30]}...")
    print(f"   ¿Son iguales? {hash1 == hash2}")
    
    # 2. Efecto avalancha
    print("\n2. EFECTO AVALANCHA:")
    msg1 = b"Block 12345"
    msg2 = b"Block 12346"  # Solo cambia un dígito
    hash1 = calcular_hash(msg1)
    hash2 = calcular_hash(msg2)
    print(f"   Mensaje 1: {msg1.decode('utf-8')}")
    print(f"   Mensaje 2: {msg2.decode('utf-8')}")
    print(f"   Hash 1: {hash1.hex()}")
    print(f"   Hash 2: {hash2.hex()}")
    
    # Calcular diferencia en bits
    diferencia_bits = sum(bin(b1 ^ b2).count('1') for b1, b2 in zip(hash1, hash2))
    print(f"   Bits diferentes: {diferencia_bits}/256 ({diferencia_bits/256*100:.1f}%)")
    
    # 3. Tamaño fijo
    print("\n3. TAMAÑO FIJO:")
    mensajes_varios = [b"A", b"A" * 10, b"A" * 100, b"A" * 1000]
    for msg in mensajes_varios:
        hash_val = calcular_hash(msg)
        print(f"   Mensaje de {len(msg):4} bytes -> Hash de {len(hash_val)} bytes: {hash_val.hex()[:20]}...")

def comparar_algoritmos_hash():
    """Compara diferentes algoritmos de hash"""
    print("\nCOMPARACIÓN DE ALGORITMOS HASH")
    print("=" * 60)
    
    mensaje = b"Mensaje de prueba para comparar algoritmos hash"
    
    algoritmos = [
        ("SHA-224", hashes.SHA224()),
        ("SHA-256", hashes.SHA256()),
        ("SHA-384", hashes.SHA384()),
        ("SHA-512", hashes.SHA512()),
        ("SHA3-256", hashes.SHA3_256()),
        ("SHA3-512", hashes.SHA3_512()),
        ("BLAKE2b", hashes.BLAKE2b(64)),
        ("BLAKE2s", hashes.BLAKE2s(32)),
    ]
    
    print(f"Mensaje: '{mensaje.decode('utf-8')}'")
    print(f"Longitud: {len(mensaje)} bytes\n")
    
    print(f"{'Algoritmo':<12} {'Tamaño':<8} {'Hash (primeros 30 chars)':<35}")
    print("-" * 60)
    
    for nombre, algo in algoritmos:
        try:
            hash_val = calcular_hash(mensaje, algo)
            print(f"{nombre:<12} {len(hash_val):<8} {hash_val.hex()[:30]}...")
        except Exception as e:
            print(f"{nombre:<12} ERROR: {e}")

if __name__ == "__main__":
    experimento_hashes_basico()
    demostrar_propiedades_hash()
    comparar_algoritmos_hash()