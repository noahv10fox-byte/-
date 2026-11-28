# Guía rápida

## 1. Arrancar

```sh
python ANTIVIRUS.py
```

Necesitas Python 3.10 o superior. No hay que instalar nada más.

## 2. Crear la cuenta

1. Elige **1. Crear cuenta**.
2. Usuario: de 3 a 32 caracteres (letras, números, `.`, `-`, `_`).
3. Contraseña: mínimo 8 caracteres, combinando letras y números.
4. Repite la contraseña.

## 3. Iniciar sesión

Elige **2. Iniciar sesión** y entra con las credenciales que acabas de crear.
Tras cinco intentos fallidos la cuenta se bloquea 60 segundos.

## 4. Primer escaneo

1. **Escanear archivos/directorios**.
2. Elige nivel: `rápido` (nombres y EICAR), `lento` (contenido) o `profundo`
   (además entropía y cabeceras ejecutables).
3. Escribe la ruta, por ejemplo `/home/tu-usuario/Descargas` o
   `C:\Users\TuUsuario\Downloads`.

## 5. Probar las alertas

Crea un archivo con la firma de prueba EICAR y escanéalo: debe aparecer como
amenaza.

```sh
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.com
```

## 6. Otros módulos

- **Detector de Ransomware**: extensiones `.locked`, notas de rescate y cifrado
  masivo.
- **Firewall**: añade o elimina reglas y comprueba la política con
  `is_allowed`.
- **Monitor de red**: registra conexiones y detecta exfiltración hacia IPs
  públicas.
- **IPS**: detecta escaneos de puertos y bloquea el origen.
- **Análisis de configuración**: puntuación de 0 a 100 con recomendaciones.

## 7. Dónde están los datos

En `~/.antivirus_pro`. Cámbialo con `ANTIVIRUS_DATA_DIR` si quieres separar
perfiles o usar una unidad cifrada.

## 8. Ejecutar las pruebas

```sh
python -m unittest discover -s tests -v
```
