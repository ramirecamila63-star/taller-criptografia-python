from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
import os

def generar_claves_si_no_existen():
    """Genera claves RSA si no existen"""
    if not os.path.exists("private_key.pem") or not os.path.exists("public_key.pem"):
        print("Generando nuevas claves RSA...")
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        
        # Guardar clave privada
        with open("private_key.pem", "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
        
        # Guardar clave pública
        with open("public_key.pem", "wb") as f:
            f.write(private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
        print("Claves generadas y guardadas")
    else:
        print("Claves ya existen")

def cargar_claves():
    """Carga las claves desde archivos"""
    with open("private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    
    with open("public_key.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    
    return private_key, public_key

def cifrar_archivo(archivo_entrada, archivo_salida):
    """Cifra un archivo usando RSA"""
    _, public_key = cargar_claves()
    
    with open(archivo_entrada, "rb") as f:
        datos = f.read()
    
    # RSA tiene límite de tamaño, solo archivos pequeños
    if len(datos) > 190:  # Límite para RSA 2048
        raise ValueError("Archivo demasiado grande para RSA. Use cifrado híbrido.")
    
    cifrado = public_key.encrypt(
        datos,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    with open(archivo_salida, "wb") as f:
        f.write(cifrado)
    
    print(f"Archivo '{archivo_entrada}' cifrado como '{archivo_salida}'")

def descifrar_archivo(archivo_cifrado, archivo_salida):
    """Descifra un archivo usando RSA"""
    private_key, _ = cargar_claves()
    
    with open(archivo_cifrado, "rb") as f:
        datos_cifrados = f.read()
    
    descifrado = private_key.decrypt(
        datos_cifrados,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    with open(archivo_salida, "wb") as f:
        f.write(descifrado)
    
    print(f"Archivo '{archivo_cifrado}' descifrado como '{archivo_salida}'")

# Ejemplo de uso
if __name__ == "__main__":
    generar_claves_si_no_existen()
    
    # Crear un archivo de prueba pequeño
    archivo_prueba = "mensaje_secreto.txt"
    with open(archivo_prueba, "w") as f:
        f.write("Este es un mensaje secreto para cifrar con RSA.")
    
    print(f"Archivo de prueba creado: {archivo_prueba}")
    print(f"Tamaño del archivo: {os.path.getsize(archivo_prueba)} bytes")
    
    # Cifrar el archivo
    archivo_cifrado = "mensaje_cifrado.bin"
    cifrar_archivo(archivo_prueba, archivo_cifrado)
    
    # Descifrar el archivo
    archivo_descifrado = "mensaje_descifrado.txt"
    descifrar_archivo(archivo_cifrado, archivo_descifrado)
    
    # Verificar contenido
    with open(archivo_descifrado, "r") as f:
        contenido = f.read()
    print(f"Contenido descifrado: '{contenido}'")
    
    # Limpiar archivos temporales
    os.remove(archivo_prueba)
    os.remove(archivo_cifrado)
    os.remove(archivo_descifrado)
    print("Archivos temporales eliminados")