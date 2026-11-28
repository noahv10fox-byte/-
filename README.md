# Antivirus Profesional

Antivirus de laboratorio escrito en Python, sin dependencias externas y sin
privilegios: escanea archivos, detecta ransomware, audita configuración y
gestiona reglas de firewall, conexiones de red e intentos de intrusión desde una
interfaz de terminal.

> **Aviso**: es una herramienta educativa y de análisis. No sustituye a un
> antivirus del sistema operativo ni implementa protección en tiempo real; el
> firewall y el bloqueo de IPs son una capa de política local, no reglas del
> kernel.

## Características

| Módulo | Qué hace |
| --- | --- |
| Escáner | Tres niveles (rápido, lento, profundo): firma EICAR, dobles extensiones, patrones de shell inversa, PowerShell codificado, mineros, ejecutables camuflados y entropía alta. |
| Cuarentena | Mueve a una carpeta aislada los archivos con amenazas que sí se revisaron, guarda su ruta, tamaño y hash SHA-256, y los restaura sin sobrescribir nada. |
| Ransomware | Extensiones típicas, notas de rescate, archivos recientes cifrados y cifrado masivo por directorio. |
| Firewall | Reglas entrantes/salientes por protocolo y puerto, interruptor de encendido y consulta de política. |
| Monitor de red | Registro de conexiones, puertos sensibles, estadísticas y detección de exfiltración hacia destinos públicos. |
| IPS | Escaneo de puertos, fuerza bruta, puertos sensibles, bloqueo automático y manual de IPs. |
| Configuración | Permisos del directorio de datos, política de contraseñas, reglas peligrosas y puntuación de 0 a 100 con recomendaciones. |
| Cuentas | Registro e inicio de sesión con PBKDF2-HMAC-SHA256 (260 000 iteraciones), sal por usuario y bloqueo temporal tras cinco fallos. |

## Requisitos

- Python 3.10 o superior (solo biblioteca estándar).
- Windows, Linux o macOS.

## Uso

```sh
python ANTIVIRUS.py
```

En Linux/macOS también `./ANTIVIRUS.py` si el fichero conserva el permiso de
ejecución. La primera vez crea una cuenta; después inicia sesión y usa el panel
de control.

Los datos (usuarios, reglas, registros, informes) se guardan en
`~/.antivirus_pro`. Para usar otra ubicación:

```sh
ANTIVIRUS_DATA_DIR=/ruta/segura python ANTIVIRUS.py
```

## Pruebas

```sh
python -m unittest discover -s tests -v
```

79 pruebas cubren autenticación (incluido el login sin distinción de
mayúsculas y el bloqueo por intentos), escáner (omisión de directorios de
dependencias, cobertura de archivos grandes, ilegibles o leídos en parte),
cuarentena (archivos no revisados que nunca se mueven, restauración sin
sobrescribir y detección de copias alteradas), ransomware, firewall, red,
IPS, análisis de configuración y base de datos.

## Estructura

```
ANTIVIRUS.py              Interfaz de terminal
modules/
  auth.py                 Registro, login y cambio de contraseña
  database.py             Amenazas, preferencias y logs
  storage.py              JSON atómico y directorio de datos
  scanner.py              Escáner antimalware
  quarantine.py           Cuarentena y restauración de archivos
  ransomware_detector.py  Detección de ransomware
  firewall.py             Reglas y política de firewall
  network_monitor.py      Conexiones, estadísticas y exfiltración
  intrusion_prevention.py IPS y bloqueo de IPs
  config_analyzer.py      Auditoría de configuración y puntuación
tests/                    Suite de unittest
```

## Seguridad

- Las contraseñas se guardan solo como digest PBKDF2 con sal aleatoria; nunca en
  claro.
- Las comparaciones de hashes usan `hmac.compare_digest`.
- Las escrituras son atómicas (fichero temporal + `os.replace`), así que un
  corte no corrompe los datos.
- El escaneo es de solo lectura: no borra ni modifica archivos.
- La cuarentena solo acepta archivos con estado `scanned` o `partial`: lo
  que no se revisó nunca se mueve. La restauración verifica el SHA-256 y se
  niega a sobrescribir un archivo existente.
- Antes de mover nada, el escaneo muestra la lista de archivos con
  amenazas y su estado de revisión, y pide confirmar cuáles se mueven, para
  que un falso positivo no saque un archivo legítimo.
- Un archivo que no se pudo revisar (demasiado grande, sin permiso de
  lectura o del que solo se leyó el inicio) nunca se informa como seguro:
  el resultado lo marca como `skipped` o `partial` y el resumen muestra los
  contadores de archivos omitidos, parciales y directorios ilegibles.
- El programa no abre sockets ni cambia el firewall del sistema.

## Limitaciones

- Las firmas son locales y estáticas; no hay actualización desde Internet.
- La detección es heurística: puede dar falsos positivos con archivos
  comprimidos o cifrados legítimos.
- La cuarentena aísla por ubicación, no cifra: no es una copia de seguridad y
  no conviene ejecutar nada de su carpeta.
- El firewall y el bloqueo de IPs no aplican reglas reales del sistema.

## Licencia

MIT. Consulta [LICENSE](LICENSE).
