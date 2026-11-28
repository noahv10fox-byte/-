# Ejecución y operación

## Arranque

```sh
python ANTIVIRUS.py
```

El programa no necesita instalación ni dependencias: usa solo la biblioteca
estándar de Python 3.10+.

## Comprobación rápida del entorno

```sh
python --version
python -c "import modules.scanner, modules.auth; print('módulos OK')"
python -m unittest discover -s tests
```

## Dónde se guarda el estado

Todo vive en `~/.antivirus_pro` (o en `ANTIVIRUS_DATA_DIR`):

| Fichero | Contenido |
| --- | --- |
| `users.json` | Sal, digest PBKDF2 e iteraciones de cada cuenta |
| `logs.json` | Últimos 2000 eventos |
| `threats.json` | Firmas añadidas y versión de la base |
| `settings.json` | Preferencias por usuario |
| `firewall.json` | Reglas y estado del firewall |
| `network.json` | Últimas 2000 conexiones registradas |
| `ips_events.json` | Detecciones del IPS |
| `ips_blocked.json` | IPs bloqueadas y su motivo |
| `last_report.json` | Último informe de configuración |

## Copias de seguridad

Basta con copiar el directorio de datos. Al ser JSON, se puede inspeccionar y
versionar sin herramientas especiales:

```sh
cp -r ~/.antivirus_pro ~/.antivirus_pro.bak
```

## Restablecer

Cierra el programa y mueve el directorio:

```sh
mv ~/.antivirus_pro ~/.antivirus_pro.viejo
```

Se creará uno nuevo en el siguiente arranque. No hay ningún dato fuera de ese
directorio.

## Ejecución en CI

```sh
ANTIVIRUS_DATA_DIR="$(mktemp -d)" python -m unittest discover -s tests
```

La suite no toca los datos reales porque cada prueba define su propio
`ANTIVIRUS_DATA_DIR`.

## Problemas frecuentes

**`ModuleNotFoundError: No module named 'modules'`**
Ejecuta el programa desde la raíz del repositorio, no desde dentro de
`modules/`.

**Caracteres raros en Windows**
El programa fuerza UTF-8 en la salida. Si tu consola no dibuja los emojis, se
sustituyen por `?` en lugar de romper la ejecución.

**`Permission denied` al escanear**
El escáner omite los archivos que no puede leer y los cuenta como errores en el
resumen; no se detiene.

**La cuenta queda bloqueada**
Cinco intentos fallidos bloquean el acceso 60 segundos. Espera y vuelve a
intentarlo.
