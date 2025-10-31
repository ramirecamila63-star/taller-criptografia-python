from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature
import os

def cargar_claves():
    """Carga las claves RSA"""
    with open("private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    
    with open("public_key.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    
    return private_key, public_key

def firmar_mensaje(mensaje, private_key):
    """Firma un mensaje con la clave privada"""
    firma = private_key.sign(
        mensaje,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return firma

def verificar_firma(mensaje, firma, public_key):
    """Verifica una firma con la clave pública"""
    try:
        public_key.verify(
            firma,
            mensaje,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False

def demostrar_firmas():
    """Demuestra el funcionamiento de firmas digitales"""
    private_key, public_key = cargar_claves()
    
    # Mensajes de ejemplo (en bytes)
    mensajes = [
        b"Transferir $1000 a cuenta 12345",
        b"Autorizo el contrato #2024",
        b"Mensaje importante del sistema"
    ]
    
    print("DEMOSTRACIÓN DE FIRMAS DIGITALES")
    print("=" * 50)
    
    # Firmar y verificar cada mensaje
    firmas = []
    for i, mensaje in enumerate(mensajes):
        print(f"\nMensaje {i+1}: {mensaje.decode('utf-8')}")
        
        # Firmar
        firma = firmar_mensaje(mensaje, private_key)
        firmas.append(firma)
        print(f"  Firma: {firma.hex()[:40]}...")
        
        # Verificar firma correcta
        es_valida = verificar_firma(mensaje, firma, public_key)
        print(f"  Firma válida: {es_valida}")
    
    # Intentar verificar con mensaje modificado
    print("\n--- PRUEBA DE SEGURIDAD ---")
    mensaje_original = b"Transferir $1000 a cuenta 12345"
    mensaje_modificado = b"Transferir $5000 a cuenta 12345"
    
    firma_original = firmar_mensaje(mensaje_original, private_key)
    
    print(f"Mensaje original: {mensaje_original.decode('utf-8')}")
    print(f"Mensaje modificado: {mensaje_modificado.decode('utf-8')}")
    
    # Verificar firma original con mensaje modificado
    es_valida = verificar_firma(mensaje_modificado, firma_original, public_key)
    print(f"Firma válida con mensaje modificado: {es_valida} (debería ser False)")
    
    # Firmar documento completo (usando string normal y luego encode)
    print("\n--- FIRMA DE DOCUMENTO ---")
    documento_texto = """CONTRATO DE CONFIDENCIALIDAD

Entre las partes acordamos mantener confidencialidad 
sobre la información compartida en este proyecto.

Firmado: [Usuario]
Fecha: 2024-01-01"""
    
    documento = documento_texto.encode('utf-8')
    firma_documento = firmar_mensaje(documento, private_key)
    
    # Calcular hash del documento
    digest = hashes.Hash(hashes.SHA256())
    digest.update(documento)
    hash_documento = digest.finalize()
    
    print(f"Documento firmado. Hash del documento: {hash_documento.hex()[:30]}...")
    print(f"Firma del documento: {firma_documento.hex()[:40]}...")
    
    # Verificar documento
    es_valido = verificar_firma(documento, firma_documento, public_key)
    print(f"Firma del documento válida: {es_valido}")
    
    # Demostrar que la firma es específica para este documento
    print("\n--- VERIFICACIÓN DE INTEGRIDAD ---")
    documento_modificado_texto = """CONTRATO DE CONFIDENCIALIDAD

Entre las partes acordamos mantener confidencialidad 
sobre la información compartida en este proyecto.

Firmado: [Usuario]
Fecha: 2024-01-01
NOTA: Este documento fue modificado"""
    
    documento_modificado = documento_modificado_texto.encode('utf-8')
    es_valido_modificado = verificar_firma(documento_modificado, firma_documento, public_key)
    print(f"Firma válida con documento modificado: {es_valido_modificado} (debería ser False)")

def ejemplo_firma_verificacion_practica():
    """Ejemplo práctico de firma y verificación"""
    print("\n" + "="*60)
    print("EJEMPLO PRÁCTICO: FIRMA Y VERIFICACIÓN")
    print("="*60)
    
    private_key, public_key = cargar_claves()
    
    # Simular un mensaje importante
    mensaje_importante = b"APROBAR TRANSACCION #78901 POR $1500"
    
    print("Escenario: Firma de una transacción bancaria")
    print(f"Mensaje original: {mensaje_importante.decode('utf-8')}")
    
    # 1. Firmar el mensaje
    firma = firmar_mensaje(mensaje_importante, private_key)
    print(f"\n1. FIRMA GENERADA: {firma.hex()[:50]}...")
    
    # 2. Verificar la firma (lado del banco)
    print("\n2. VERIFICACIÓN EN EL BANCO:")
    verificacion = verificar_firma(mensaje_importante, firma, public_key)
    print(f"   ¿Firma válida? {verificacion}")
    
    if verificacion:
        print("Transacción autorizada")
    else:
        print("Transacción rechazada")
    
    # 3. Intentar fraude
    print("\n3. INTENTO DE FRAUDE:")
    mensaje_fraudulento = b"APROBAR TRANSACCION #78901 POR $15000"  # Cambió $1500 por $15000
    print(f"   Mensaje fraudulento: {mensaje_fraudulento.decode('utf-8')}")
    
    verificacion_fraude = verificar_firma(mensaje_fraudulento, firma, public_key)
    print(f"   ¿Firma válida para mensaje fraudulento? {verificacion_fraude}")
    
    if not verificacion_fraude:
        print("Fraude detectado - Transacción bloqueada")

if __name__ == "__main__":
    demostrar_firmas()
    ejemplo_firma_verificacion_practica()
    
    print("\n" + "="*60)
    print("RESUMEN DE FIRMAS DIGITALES")
    print("="*60)
    print("✓ Solo el dueño de la clave privada puede firmar")
    print("✓ Cualquiera con la clave pública puede verificar")
    print("✓ Si el mensaje cambia, la verificación falla")
    print("✓ Garantiza autenticidad e integridad")
    print("✓ Previene repudio (no puede negar que firmó)")