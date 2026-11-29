# Brynet

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/License-GPL--3.0-green)

Brynet es un escaner de dispositivos en una red local que usa Nmap.
Le das una IP, una red CIDR o un rango, y te muestra los dispositivos
activos con su hostname, IP, direccion MAC, estado y, si quieres,
sus puertos y servicios abiertos. Guarda los resultados en TXT y/o JSON.

Creado por oqidi3.

## Metas

- Que cualquiera pueda ver qué dispositivos hay en su propia red
  local, rápido y sin complicaciones.
- Resultados claros y guardados en TXT o JSON, listos para revisar
  o usar en otros scripts.
- Ser seguro por defecto: solo redes privadas, sin sorpresas.

## No es para esto

- No es una herramienta para escanear redes ajenas sin permiso.
- No es un escáner de vulnerabilidades ni una herramienta de ataque.
- No busca identificar personas, solo dispositivos en tu red.

## Que hace

- Descubre dispositivos activos en tu red local con Nmap (-sn).
- Muestra por cada dispositivo: nombre, IP, MAC, estado y protocolos/puertos.
- Si le pasas --ports, detecta servicios en esos puertos (-sV).
- Guarda todos los hosts encontrados, incluso los que no tienen
  puertos abiertos (esto corrige un bug del script original, que
  solo guardaba hosts dentro del bucle de puertos).
- Valida el objetivo antes de escanear: acepta IP, CIDR o rango
  (192.168.1.1-20).
- Por defecto solo permite redes privadas. Para otro objetivo hay
  que usar --force a conciencia.

## Caracteristicas

- Banner ASCII de Brynet.
- Interfaz por linea de comandos con argparse (--ports, --format,
  --output, --force, --no-color, --quiet, --version).
- Compatible con el uso original: si no le pasas objetivo, te lo
  pide por teclado.
- Salida en TXT, JSON o ambas.
- Nombres de archivo con fecha y hora:
  resultado_escaneo_YYYYMMDD_HHMMSS.txt / .json
- Colores opcionales con termcolor (si no esta instalado, funciona
  en texto plano).
- Manejo limpio de errores y de Ctrl+C (codigo de salida 130).

## Requisitos

- Python 3.9 o superior.
- Nmap instalado en el sistema.
- Las librerias de requirements.txt (python-nmap y termcolor).

## Instalacion

```
git clone https://github.com/oqidi3/brynet.git
cd brynet
pip install -r requirements.txt
```

Instala Nmap segun tu sistema:

```
Debian / Ubuntu: sudo apt update && sudo apt install nmap
macOS (con Homebrew): brew install nmap
Windows: descarga el instalador desde la pagina oficial de Nmap
y anade Nmap al PATH.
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
- --force: permitir objetivos que no son redes privadas.
- --no-color: desactivar colores.
- --quiet: salida minima, sin banner ni animacion.
- --version: muestra la version (2.0.0).

## Ejemplo de salida

```
******************************
* Dispositivo #1 *
Nombre:        router.local
Direccion Ip:  192.168.1.1
Direccion MAC: AA:BB:CC:DD:EE:FF
Estado:        up

* Protocolos *
        Protocolo: tcp
                Puerto: 80      Estado: open    Servicio: http

Total de dispositivos encontrados: 3
```

El JSON guardado incluye tool, version, target, scanned_at,
total_hosts y hosts.

## Estructura del proyecto

```
brynet/
├── brynet.py         # Escaner (punto de entrada)
├── README.md         # Este archivo
├── requirements.txt  # Dependencias de Python
├── LICENSE           # Licencia GPL-3.0
└── .gitignore        # Archivos que no se suben al repo
```

## Uso legal y etico

Escanea unicamente redes que te pertenecen o para las que tienes
autorizacion expresa. Escanear redes ajenas sin permiso puede ser
ilegal y puede meterte en problemas. Brynet solo acepta redes
privadas por defecto por esta razon.

## Creditos

- Creado por oqidi3.
- Version 2.0.0.
- Hecho con Python y Nmap.

## Licencia

Licencia GPL-3.0. Vease el archivo LICENSE.
