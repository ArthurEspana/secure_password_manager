# Gestor de Contraseñas - UCB ART

## Instalación y Ejecución

```bash
pip install -r requirements.txt
python password_manager.py
```

## Descripción

Gestor de contraseñas que implementa cifrado AES-256, derivación de claves PBKDF2 y hash Argon2 para proteger información sensible. Las contraseñas se almacenan encriptadas en una base de datos SQLite local.

## Funcionalidades

El sistema permite agregar, ver, buscar y eliminar contraseñas de forma segura. Requiere una contraseña maestra para acceder y todas las contraseñas se almacenan encriptadas.

## Seguridad

- Cifrado AES-256 para contraseñas
- PBKDF2 con 100,000 iteraciones para derivación de claves
- Argon2 para hash de contraseña maestra
- Salt único por contraseña
- Validación de entrada
- Almacenamiento local encriptado

## Uso

Al ejecutar el programa se solicita configurar una contraseña maestra (mínimo 12 caracteres). Una vez configurada, se puede acceder al menú principal para gestionar contraseñas.