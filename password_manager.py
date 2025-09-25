import os
import sqlite3
import hashlib
import secrets
import base64
from datetime import datetime
from getpass import getpass
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from argon2 import PasswordHasher

class PasswordManager:
    def __init__(self, db_path="passwords.db"):
        self.db_path = db_path
        self.key = None
        self.cipher_suite = None
        self.ph = PasswordHasher()
        self.master_password_hash = None
        
        if not os.path.exists("data"):
            os.makedirs("data")
        self.db_path = os.path.join("data", db_path)
        
        self.setup_database()
        self.authenticate_user()
    
    def setup_database(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                username TEXT NOT NULL,
                encrypted_password TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS master_auth (
                id INTEGER PRIMARY KEY,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def get_key(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key
    
    def create_salt(self) -> bytes:
        return secrets.token_bytes(16)
    
    def encrypt_password(self, password: str) -> tuple:
        salt = self.create_salt()
        key = self.get_key(self.master_password, salt)
        cipher_suite = Fernet(key)
        encrypted_password = cipher_suite.encrypt(password.encode())
        return encrypted_password, salt
    
    def decrypt_password(self, encrypted_password: bytes, salt: bytes) -> str:
        key = self.get_key(self.master_password, salt)
        cipher_suite = Fernet(key)
        decrypted_password = cipher_suite.decrypt(encrypted_password)
        return decrypted_password.decode()
    
    def hash_master_password(self, password: str) -> tuple:
        salt = self.create_salt()
        password_hash = self.ph.hash(password + salt.hex())
        return password_hash, salt
    
    def check_master_password(self, password: str, stored_hash: str, salt: bytes) -> bool:
        try:
            self.ph.verify(stored_hash, password + salt.hex())
            return True
        except:
            return False
    
    def authenticate_user(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT password_hash, salt FROM master_auth WHERE id = 1")
        result = cursor.fetchone()
        
        if result:
            stored_hash, salt_hex = result
            salt = bytes.fromhex(salt_hex)
            
            while True:
                master_password = getpass("Ingrese su contraseña maestra: ")
                if self.check_master_password(master_password, stored_hash, salt):
                    self.master_password = master_password
                    break
                else:
                    print("Contraseña maestra incorrecta. Intente nuevamente.")
        else:
            print("Configuración inicial - Crear contraseña maestra")
            print("La contraseña maestra debe ser segura (mínimo 12 caracteres)")
            
            while True:
                master_password = getpass("Ingrese nueva contraseña maestra: ")
                if len(master_password) < 12:
                    print("La contraseña debe tener al menos 12 caracteres")
                    continue
                
                confirm_password = getpass("Confirme la contraseña maestra: ")
                if master_password != confirm_password:
                    print("Las contraseñas no coinciden")
                    continue
                
                password_hash, salt = self.hash_master_password(master_password)
                
                cursor.execute(
                    "INSERT INTO master_auth (password_hash, salt) VALUES (?, ?)",
                    (password_hash, salt.hex())
                )
                conn.commit()
                
                self.master_password = master_password
                print("Contraseña maestra creada exitosamente")
                break
        
        conn.close()
    
    def save_password(self, service: str, username: str, password: str):
        if not service or not username or not password:
            print("Todos los campos son obligatorios")
            return False
        
        if self.password_exists(service, username):
            print("Ya existe una contraseña para este servicio y usuario")
            return False
        
        encrypted_password, salt = self.encrypt_password(password)
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute(
            "INSERT INTO passwords (service, username, encrypted_password, salt) VALUES (?, ?, ?, ?)",
            (service, username, encrypted_password, salt)
        )
        conn.commit()
        conn.close()
        
        print(f"Contraseña para '{service}' guardada correctamente")
        return True
    
    def password_exists(self, service: str, username: str) -> bool:
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute(
            "SELECT COUNT(*) FROM passwords WHERE service = ? AND username = ?",
            (service, username)
        )
        count = cursor.fetchone()[0]
        conn.close()
        
        return count > 0
    
    def show_passwords(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute(
            "SELECT id, service, username, created_at FROM passwords ORDER BY created_at DESC"
        )
        passwords = cursor.fetchall()
        conn.close()
        
        if not passwords:
            print("No hay contraseñas almacenadas")
            return []
        
        print("\n" + "="*60)
        print("|" + " " * 20 + "CONTRASEÑAS ALMACENADAS" + " " * 15 + "|")
        print("="*60)
        print(f"{'#':<3} {'Servicio':<20} {'Usuario':<20} {'Fecha':<12}")
        print("-"*60)
        
        for i, (id, service, username, created_at) in enumerate(passwords, 1):
            service_display = service[:17] + "..." if len(service) > 20 else service
            username_display = username[:17] + "..." if len(username) > 20 else username
            date_display = created_at[:10] if created_at else "N/A"
            
            print(f"{i:<3} {service_display:<20} {username_display:<20} {date_display:<12}")
        
        print("="*60)
        return passwords
    
    def view_password(self, password_id: int):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute(
            "SELECT service, username, encrypted_password, salt FROM passwords WHERE id = ?",
            (password_id,)
        )
        result = cursor.fetchone()
        conn.close()
        
        if not result:
            print("Contraseña no encontrada")
            return
        
        service, username, encrypted_password, salt = result
        
        try:
            decrypted_password = self.decrypt_password(encrypted_password, salt)
            
            print(f"\nDetalles de la contraseña:")
            print(f"Servicio: {service}")
            print(f"Usuario: {username}")
            print(f"Contraseña: {decrypted_password}")
            
        except Exception as e:
            print("Error al desencriptar la contraseña")
    
    def find_password(self, service: str):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute(
            "SELECT id, service, username, created_at FROM passwords WHERE service LIKE ? ORDER BY created_at DESC",
            (f"%{service}%",)
        )
        results = cursor.fetchall()
        conn.close()
        
        if not results:
            print(f"No se encontraron contraseñas para '{service}'")
            return
        
        print(f"\nResultados para '{service}':")
        print("-"*60)
        print(f"{'#':<3} {'Servicio':<20} {'Usuario':<20} {'Fecha':<12}")
        print("-"*60)
        
        for i, (id, service_name, username, created_at) in enumerate(results, 1):
            service_display = service_name[:17] + "..." if len(service_name) > 20 else service_name
            username_display = username[:17] + "..." if len(username) > 20 else username
            date_display = created_at[:10] if created_at else "N/A"
            
            print(f"{i:<3} {service_display:<20} {username_display:<20} {date_display:<12}")
        
        print("-"*60)
    
    def remove_password(self, password_id: int):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT service, username FROM passwords WHERE id = ?", (password_id,))
        result = cursor.fetchone()
        
        if not result:
            print("Contraseña no encontrada")
            conn.close()
            return False
        
        service, username = result
        
        confirm = input(f"¿Está seguro de eliminar la contraseña para '{service}' - '{username}'? (s/N): ")
        if confirm.lower() != 's':
            print("Eliminación cancelada")
            conn.close()
            return False
        
        cursor.execute("DELETE FROM passwords WHERE id = ?", (password_id,))
        conn.commit()
        conn.close()
        
        print(f"Contraseña para '{service}' eliminada correctamente")
        return True
    
    def update_master_password(self):
        print("Cambio de contraseña maestra")
        
        current_password = getpass("Ingrese su contraseña maestra actual: ")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT password_hash, salt FROM master_auth WHERE id = 1")
        result = cursor.fetchone()
        
        if not result:
            print("Error al verificar contraseña maestra")
            conn.close()
            return False
        
        stored_hash, salt_hex = result
        salt = bytes.fromhex(salt_hex)
        
        if not self.check_master_password(current_password, stored_hash, salt):
            print("Contraseña maestra incorrecta")
            conn.close()
            return False
        
        while True:
            new_password = getpass("Ingrese nueva contraseña maestra: ")
            if len(new_password) < 12:
                print("La contraseña debe tener al menos 12 caracteres")
                continue
            
            confirm_password = getpass("Confirme la nueva contraseña maestra: ")
            if new_password != confirm_password:
                print("Las contraseñas no coinciden")
                continue
            
            break
        
        new_hash, new_salt = self.hash_master_password(new_password)
        
        cursor.execute(
            "UPDATE master_auth SET password_hash = ?, salt = ? WHERE id = 1",
            (new_hash, new_salt.hex())
        )
        conn.commit()
        conn.close()
        
        self.master_password = new_password
        print("Contraseña maestra actualizada correctamente")
        return True

def main():
    print("="*60)
    print("|" + " " * 15 + "GESTOR DE CONTRASEÑAS" + " " * 15 + "|")
    print("|" + " " * 20 + "UCB - ART" + " " * 20 + "|")
    print("="*60)
    
    try:
        manager = PasswordManager()
        
        while True:
            print("\nSeleccione una opción:")
            print("[1] Agregar nueva contraseña")
            print("[2] Ver contraseñas almacenadas")
            print("[3] Buscar contraseña por servicio")
            print("[4] Eliminar contraseña")
            print("[5] Cambiar contraseña maestra")
            print("[6] Salir")
            
            choice = input("\nOpción: ").strip()
            
            if choice == "1":
                print("\n" + "="*40)
                print("|" + " " * 8 + "AGREGAR NUEVA CONTRASEÑA" + " " * 7 + "|")
                print("="*40)
                
                service = input("Ingrese el nombre del servicio: ").strip()
                username = input("Ingrese el usuario o correo: ").strip()
                password = getpass("Ingrese la contraseña: ")
                confirm_password = getpass("Confirmar contraseña: ")
                
                if password != confirm_password:
                    print("Las contraseñas no coinciden")
                else:
                    manager.save_password(service, username, password)
                
                input("\nPresione Enter para continuar...")
            
            elif choice == "2":
                passwords = manager.show_passwords()
                
                if passwords and input("\nSeleccione número para ver detalles o '0' para volver: ").strip() != "0":
                    try:
                        list_number = int(input("Ingrese el número de la contraseña: "))
                        if 1 <= list_number <= len(passwords):
                            password_id = passwords[list_number - 1][0]  # Obtener el ID real
                            manager.view_password(password_id)
                        else:
                            print("Número fuera de rango")
                    except ValueError:
                        print("Número inválido")
                    except Exception as e:
                        print(f"Error: {e}")
                
                input("\nPresione Enter para continuar...")
            
            elif choice == "3":
                service = input("\nIngrese el nombre del servicio a buscar: ").strip()
                manager.find_password(service)
                input("\nPresione Enter para continuar...")
            
            elif choice == "4":
                passwords = manager.show_passwords()
                if passwords:
                    try:
                        list_number = int(input("\nIngrese el número de la contraseña a eliminar: "))
                        if 1 <= list_number <= len(passwords):
                            password_id = passwords[list_number - 1][0]  # Obtener el ID real
                            manager.remove_password(password_id)
                        else:
                            print("Número fuera de rango")
                    except ValueError:
                        print("Número inválido")
                    except Exception as e:
                        print(f"Error: {e}")
                
                input("\nPresione Enter para continuar...")
            
            elif choice == "5":
                manager.update_master_password()
                input("\nPresione Enter para continuar...")
            
            elif choice == "6":
                print("\nHasta luego! Sus contraseñas están seguras.")
                break
            
            else:
                print("Opción inválida. Intente nuevamente.")
    
    except KeyboardInterrupt:
        print("\n\nPrograma interrumpido por el usuario.")
    except Exception as e:
        print(f"\nError inesperado: {e}")

if __name__ == "__main__":
    main()