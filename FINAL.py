import csv
import os
import getpass
import base64
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

ARCHIVO_CSV = "usuarios_rsa.csv"
PUBLIC_KEY_FILE = "clave_publica.pem"
PRIVATE_KEY_FILE = "clave_privada.pem"

# --- FUNCIONES CRIPTOGRÁFICAS RSA ---

def encriptar_con_rsa(texto_plano):
    """
    Usa la CLAVE PÚBLICA para encriptar la contraseña.
    Devuelve un string en Base64 para poder guardarlo en el CSV.
    """
    if not os.path.exists(PUBLIC_KEY_FILE):
        raise FileNotFoundError(f"No se encontró {PUBLIC_KEY_FILE}. Ejecuta el primer script.")

    with open(PUBLIC_KEY_FILE, "rb") as f:
        public_key = RSA.import_key(f.read())
    
    # Usamos cifrado OAEP (estándar seguro)
    cipher = PKCS1_OAEP.new(public_key)
    texto_bytes = texto_plano.encode("utf-8")
    encriptado = cipher.encrypt(texto_bytes)
    
    # Convertimos a Base64 para que sea texto legible en el CSV
    return base64.b64encode(encriptado).decode("utf-8")

def desencriptar_con_rsa(texto_base64):
    """
    Usa la CLAVE PRIVADA para recuperar la contraseña original.
    """
    if not os.path.exists(PRIVATE_KEY_FILE):
        raise FileNotFoundError(f"No se encontró {PRIVATE_KEY_FILE}. Necesitas la llave privada para entrar.")

    with open(PRIVATE_KEY_FILE, "rb") as f:
        private_key = RSA.import_key(f.read())
    
    cipher = PKCS1_OAEP.new(private_key)
    
    try:
        encriptado_bytes = base64.b64decode(texto_base64)
        desencriptado = cipher.decrypt(encriptado_bytes)
        return desencriptado.decode("utf-8")
    except Exception as e:
        return None # Fallo en desencriptación

# --- GESTIÓN DE DATOS CSV ---

def cargar_usuarios():
    if not os.path.exists(ARCHIVO_CSV):
        # Crear usuario por defecto encriptado
        print("Creando archivo nuevo con usuario admin...")
        pass_encriptada = encriptar_con_rsa("admin")
        datos_iniciales = {"admin": pass_encriptada}
        guardar_usuarios(datos_iniciales)
        return datos_iniciales
    
    usuarios = {}
    try:
        with open(ARCHIVO_CSV, mode='r', newline='', encoding='utf-8') as f:
            reader = csv.reader(f)
            next(reader, None) # Saltar encabezado
            for row in reader:
                if len(row) >= 2:
                    usuarios[row[0]] = row[1]
        return usuarios
    except Exception as e:
        print(f"Error leyendo CSV: {e}")
        return {}

def guardar_usuarios(datos_dict):
    try:
        with open(ARCHIVO_CSV, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["usuario", "password_encriptado_rsa"])
            for usuario, pass_enc in datos_dict.items():
                writer.writerow([usuario, pass_enc])
    except Exception as e:
        print(f"Error guardando CSV: {e}")

# --- FLUJO DEL PROGRAMA ---

def cambiar_clave(usuario_actual, pass_real_actual):
    print("\n--- CAMBIAR CONTRASEÑA ---")
    usuarios = cargar_usuarios()
    
    # Ya sabemos que el usuario está logueado, pero por seguridad pedimos la actual
    pass_input = getpass.getpass("Confirma tu contraseña actual: ")
    
    if pass_input == pass_real_actual:
        nueva_pass = getpass.getpass("Ingresa la NUEVA contraseña: ")
        confirmar_pass = getpass.getpass("Confirma la NUEVA contraseña: ")
        
        if nueva_pass == confirmar_pass:
            # ENCRIPTAMOS la nueva clave con RSA antes de guardar
            nueva_pass_encriptada = encriptar_con_rsa(nueva_pass)
            usuarios[usuario_actual] = nueva_pass_encriptada
            guardar_usuarios(usuarios)
            print("✅ ¡Contraseña encriptada con RSA y guardada!")
            return nueva_pass # Retornamos la nueva clave para mantener la sesión actualizada
        else:
            print("❌ Las contraseñas nuevas no coinciden.")
    else:
        print("❌ La contraseña actual es incorrecta.")
    return pass_real_actual

def mostrar_menu_test():
    print("\n" + "="*20)
    print("      TEST")
    print("="*20)
    input("\nPresiona Enter para volver...")

def menu_principal(usuario, pass_real):
    while True:
        print(f"\nUsuario: {usuario} | Sistema RSA")
        print("1. Cambiar la clave")
        print("2. Ingresar al menú (Test)")
        print("3. Salir")
        
        opcion = input("Opción: ")
        
        if opcion == "1":
            # Actualizamos la pass_real si se cambió
            pass_real = cambiar_clave(usuario, pass_real)
        elif opcion == "2":
            mostrar_menu_test()
        elif opcion == "3":
            break

def login():
    print("=== LOGIN CON RSA (pycryptodome) ===")
    usuarios = cargar_usuarios()
    
    usuario_input = input("Usuario: ")
    password_input = getpass.getpass("Contraseña: ")
    
    if usuario_input in usuarios:
        # Obtenemos la contraseña encriptada del CSV
        pass_encriptada_guardada = usuarios[usuario_input]
        
        # Desencriptamos usando la LLAVE PRIVADA
        pass_real_guardada = desencriptar_con_rsa(pass_encriptada_guardada)
        
        if pass_real_guardada == password_input:
            print("✅ Clave desencriptada y verificada correctamente.")
            menu_principal(usuario_input, password_input)
        else:
            print("❌ Contraseña incorrecta.")
    else:
        print("❌ Usuario no encontrado.")

if __name__ == "__main__":
    if not os.path.exists(PUBLIC_KEY_FILE) or not os.path.exists(PRIVATE_KEY_FILE):
        print("⚠️ ERROR: No se encuentran las llaves .pem. Ejecuta primero el generador de llaves.")
    else:
        login()