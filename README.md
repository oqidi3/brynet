# Brynet

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/License-GPL--3.0-green)

Brynet es un escáner de dispositivos en una red local que usa Nmap.
Le das una IP, una red CIDR o un rango, y te muestra los dispositivos
activos con su hostname, IP, dirección MAC, estado y, si quieres,
sus puertos y servicios abiertos. Guarda los resultados en TXT y/o JSON.

Creado por oqidi3.

## Que hace

- Descubre dispositivos activos en tu red local con Nmap (-sn).
- Muestra por cada dispositivo: nombre, IP, MAC, estado y protocolos/puertos.
- Si le pasas --ports, detecta servicios en esos puertos (-sV).
- Con --ports escanea los equipos activos en paralelo, con un
  límite de trabajadores (--workers, 8 por defecto) y una pausa
  entre arranques (--delay), para no saturar la red.
- Guarda los resultados por equipo en una caché local
  (~/.brynet_cache.json) con vigencia de 60 minutos
  (--cache-ttl): si repites el escaneo dentro de ese tiempo,
  reutiliza lo guardado en vez de reescanear. --no-cache fuerza
  un escaneo nuevo.
- Guarda todos los hosts encontrados, incluso los que no tienen
  puertos abiertos (esto corrige un bug del script original, que
  solo guardaba hosts dentro del bucle de puertos).
- Valida el objetivo antes de escanear: acepta IP, CIDR o rango
  (192.168.1.1-20).
- Por defecto solo permite redes privadas. Para otro objetivo hay
  que usar --force a conciencia.

## Características

- Banner ASCII de Brynet.
- Interfaz por línea de comandos con argparse (--ports, --format,
  --output, --workers, --delay, --no-cache, --cache-ttl,
  --cache-file, --force, --no-color, --quiet, --version).
- Compatible con el uso original: si no le pasas objetivo, te lo
  pide por teclado.
- Salida en TXT, JSON o ambas.
- Nombres de archivo con fecha y hora:
  resultado_escaneo_YYYYMMDD_HHMMSS.txt / .json
- Colores opcionales con termcolor (si no está instalado, funciona
  en texto plano).
- Manejo limpio de errores y de Ctrl+C (código de salida 130).

## Requisitos

- Python 3.9 o superior.
- Nmap instalado en el sistema.
- Las librerías de requirements.txt (python-nmap y termcolor).

## Instalacion

```
git clone https://github.com/oqidi3/brynet.git
cd brynet
pip install -r requirements.txt
```

Instala Nmap según tu sistema:

```
Debian / Ubuntu: sudo apt update && sudo apt install nmap
macOS (con Homebrew): brew install nmap
Windows: descarga el instalador desde la página oficial de Nmap
y añade Nmap al PATH.
```

## Uso

```
python3 brynet.py 192.168.1.0/24
python3 brynet.py
python3 brynet.py 192.168.1.0/24 --ports 22,80,443
python3 brynet.py 192.168.1.0/24 --format json
python3 brynet.py 192.168.1.0/24 --format both --output mi_red
python3 brynet.py 192.168.1.5
python3 brynet.py 192.168.1.1-20
python3 brynet.py 192.168.1.0/24 --no-color --quiet
python3 brynet.py --version
```

### Opciones

- target: IP, red CIDR o rango. Si se omite, se pide por teclado.
- --ports: puertos a escanear, p. ej. 22,80,443. Sin ella, solo
  descubrimiento de hosts (-sn).
- --format: txt, json o both. Por defecto: txt.
- --output: ruta base del archivo de salida. Sin ella:
  resultado_escaneo_YYYYMMDD_HHMMSS.
- --workers: máximo de equipos escaneados en paralelo (8).
- --delay: pausa en segundos entre arranques de escaneo (0.05).
- --no-cache: no reutilizar resultados guardados.
- --cache-ttl: minutos de vigencia de la caché (60).
- --cache-file: ruta del archivo de caché.
- --force: permitir objetivos que no son redes privadas.
- --no-color: desactivar colores.
- --quiet: salida mínima, sin banner ni animación.
- --version: muestra la versión (2.1.0).

## Ejemplo de salida

```
******************************
* Dispositivo #1 *
Nombre:        router.local
Dirección IP:  192.168.1.1
Dirección MAC: AA:BB:CC:DD:EE:FF
Estado:        up

* Protocolos *
        Protocolo: tcp
                Puerto: 80      Estado: open    Servicio: http

Total de dispositivos encontrados: 3
```

El JSON guardado incluye tool, version, target, scanned_at,
total_hosts y hosts.

## Preguntas frecuentes

- **No aparece un dispositivo que sé que está conectado.**
  Brynet usa descubrimiento con Nmap (-sn). Si el dispositivo no
  responde al ping ni al ARP, Nmap no lo lista. Prueba escanear
  su IP directamente (`python3 brynet.py 192.168.1.5`) o con
  `--ports 22,80,443` para detectar servicios.

- **Sale el error "no se encontró el programa 'nmap'".**
  Falta instalar Nmap en el sistema. En Debian/Ubuntu:
  `sudo apt update && sudo apt install nmap`. En macOS:
  `brew install nmap`. En Windows: descarga el instalador desde
  nmap.org y añade Nmap al PATH.

- **¿Cuándo uso --force?**
  Solo cuando el objetivo es tu red y tienes autorización, pero
  no es una red privada (por ejemplo, una IP pública tuya).
  Brynet solo acepta redes privadas por defecto por seguridad.

## Estructura del proyecto

```
brynet/
├── brynet.py         # Escáner (punto de entrada)
├── README.md         # Este archivo
├── CONTRIBUTING.md   # Cómo contribuir
├── CODE_OF_CONDUCT.md # Código de conducta
├── requirements.txt  # Dependencias de Python
├── LICENSE           # Licencia GPL-3.0
├── .gitignore        # Archivos que no se suben al repo
└── .github/
    ├── ISSUE_TEMPLATE.md        # Plantilla para issues
    └── PULL_REQUEST_TEMPLATE.md # Plantilla para PRs
```

## Uso legal y ético

Escanea únicamente redes que te pertenecen o para las que tienes
autorización expresa. Escanear redes ajenas sin permiso puede ser
ilegal y puede meterte en problemas. Brynet solo acepta redes
privadas por defecto por esta razon.

## Creditos

- Creado por oqidi3.
- Versión 2.1.0.
- Hecho con Python y Nmap.

## Contribuir

¿Quieres ayudar? Lee [CONTRIBUTING.md](CONTRIBUTING.md) y el
[código de conducta](CODE_OF_CONDUCT.md).

## Licencia

Licencia GPL-3.0. Véase el archivo LICENSE.
