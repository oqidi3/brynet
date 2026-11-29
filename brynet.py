#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright (c) 2026 oqidi3
# Brynet is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free
# Software Foundation, version 3. See LICENSE.
"""
Brynet 2.0.0 — Escáner de dispositivos en una red local con Nmap.

Creado por oqidi3.

Qué hace:
    Escanea un rango de red local (IP, CIDR o rango) y muestra los
    dispositivos activos, con su hostname, IP, MAC, estado y, si se
    piden, sus puertos y servicios abiertos. Guarda los resultados
    en TXT y/o JSON.

Nota ética y legal:
    Escanea ÚNICAMENTE redes que te pertenecen o para las que tienes
    autorización expresa por escrito. Escanear redes ajenas sin
    permiso puede ser ilegal. Por defecto Brynet solo acepta redes
    privadas (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16); para
    cualquier otro objetivo usa --force bajo tu propia
    responsabilidad.

Licencia: GPL-3.0. Véase LICENSE.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path

__version__ = "2.0.0"
TOOL_NAME = "BRYNET"
SEPARATOR = "******************************"

# termcolor es opcional: si no está instalado, se usa texto plano.
try:
    from termcolor import colored as _termcolor_colored
except ImportError:  # pragma: no cover - entorno sin termcolor
    _termcolor_colored = None

_NO_COLOR = False


def colored(text, color=None, *args, **kwargs):
    """Colorea el texto si termcolor está disponible y no se pidió --no-color."""
    if _NO_COLOR or _termcolor_colored is None or color is None:
        return str(text)
    try:
        return _termcolor_colored(text, color, *args, **kwargs)
    except Exception:
        return str(text)


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

def improved_banner():
    """Muestra el banner ASCII de Brynet."""
    banner = """
    ██████╗ ██████╗ ██╗   ██╗███╗   ██╗███████╗████████╗
    ██╔══██╗██╔══██╗╚██╗ ██╔╝████╗  ██║██╔════╝╚══██╔══╝
    ██████╔╝██████╔╝ ╚████╔╝ ██╔██╗ ██║█████╗     ██║
    ██╔══██╗██╔══██╗  ╚██╔╝  ██║╚██╗██║██╔══╝     ██║
    ██████╔╝██║  ██║   ██║   ██║ ╚████║███████╗   ██║
    ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═══╝╚══════╝   ╚═╝
    """
    print(colored(banner, "cyan"))


# ---------------------------------------------------------------------------
# Validación del objetivo
# ---------------------------------------------------------------------------

def validate_target(target):
    """Valida el objetivo y lo devuelve normalizado.

    Acepta:
        - Una IP: ``192.168.1.5``
        - Una red CIDR: ``192.168.1.0/24``
        - Un rango: ``192.168.1.1-20`` o ``192.168.1.1-192.168.1.20``

    Lanza ValueError con un mensaje claro si no es válido.
    """
    if target is None:
        raise ValueError("No se indicó ningún objetivo (IP, CIDR o rango).")

    target = str(target).strip()
    if not target:
        raise ValueError("No se indicó ningún objetivo (IP, CIDR o rango).")

    # Rango: 192.168.1.1-20  o  192.168.1.1-192.168.1.20
    if "-" in target and "/" not in target:
        start_s, end_s = target.split("-", 1)
        start_s = start_s.strip()
        end_s = end_s.strip()
        try:
            start_ip = ipaddress.ip_address(start_s)
        except ValueError:
            raise ValueError(
                f"Objetivo no válido: '{target}'. "
                "Usa una IP (192.168.1.5), una red CIDR "
                "(192.168.1.0/24) o un rango (192.168.1.1-20)."
            ) from None
        # Fin como número de último octeto: 192.168.1.1-20
        if end_s.isdigit():
            end_octet = int(end_s)
            if not 0 <= end_octet <= 255:
                raise ValueError(
                    f"Objetivo no válido: '{target}'. "
                    "El último octeto del rango debe estar entre 0 y 255."
                )
            if end_octet < start_ip.packed[-1]:
                raise ValueError(
                    f"Objetivo no válido: '{target}'. "
                    "El final del rango es menor que el inicio."
                )
            return target
        # Fin como IP completa
        try:
            end_ip = ipaddress.ip_address(end_s)
        except ValueError:
            raise ValueError(
                f"Objetivo no válido: '{target}'. "
                "Usa una IP (192.168.1.5), una red CIDR "
                "(192.168.1.0/24) o un rango (192.168.1.1-20)."
            ) from None
        if end_ip < start_ip:
            raise ValueError(
                f"Objetivo no válido: '{target}'. "
                "El final del rango es menor que el inicio."
            )
        return target

    # CIDR
    if "/" in target:
        try:
            ipaddress.ip_network(target, strict=False)
        except ValueError:
            raise ValueError(
                f"Objetivo no válido: '{target}'. "
                "Usa una IP (192.168.1.5), una red CIDR "
                "(192.168.1.0/24) o un rango (192.168.1.1-20)."
            ) from None
        return target

    # IP única
    try:
        ipaddress.ip_address(target)
    except ValueError:
        raise ValueError(
            f"Objetivo no válido: '{target}'. "
            "Usa una IP (192.168.1.5), una red CIDR "
            "(192.168.1.0/24) o un rango (192.168.1.1-20)."
        ) from None
    return target


def is_private_target(target):
    """Devuelve True si el objetivo es una red privada.

    Acepta IP, CIDR y rango (se comprueba la IP inicial del rango).
    Lanza ValueError si el objetivo no es válido.
    """
    target = validate_target(target)

    if "-" in target and "/" not in target:
        start_s = target.split("-", 1)[0].strip()
        ip = ipaddress.ip_address(start_s)
        return ip.is_private

    if "/" in target:
        network = ipaddress.ip_network(target, strict=False)
        return network.is_private

    return ipaddress.ip_address(target).is_private


def validate_ports(ports):
    """Valida el valor de --ports y lo devuelve normalizado.

    Acepta números de puerto separados por comas y rangos con guion:
    ``22,80,443`` o ``1-100`` o ``22,80-90,443``.
    Cada puerto debe estar entre 1 y 65535.
    Lanza ValueError con un mensaje claro si no es válido.
    """
    if ports is None:
        return None
    ports = str(ports).strip()
    if not ports:
        raise ValueError(
            "El valor de --ports está vacío. Usa puertos como "
            "'22,80,443' o rangos como '1-100'."
        )
    for part in ports.split(","):
        part = part.strip()
        if not part:
            raise ValueError(
                f"Puertos no válidos: '{ports}'. Revisa que no haya "
                "comas vacías. Ejemplo: '22,80,443'."
            )
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start_s, end_s = start_s.strip(), end_s.strip()
            if not start_s.isdigit() or not end_s.isdigit():
                raise ValueError(
                    f"Puertos no válidos: '{ports}'. Los rangos usan "
                    "números, por ejemplo '1-100'."
                )
            start, end = int(start_s), int(end_s)
            if not 1 <= start <= 65535 or not 1 <= end <= 65535:
                raise ValueError(
                    f"Puertos no válidos: '{ports}'. Los puertos van "
                    "de 1 a 65535."
                )
            if end < start:
                raise ValueError(
                    f"Puertos no válidos: '{ports}'. En el rango "
                    f"'{part}' el final es menor que el inicio."
                )
        elif not part.isdigit() or not 1 <= int(part) <= 65535:
            raise ValueError(
                f"Puertos no válidos: '{ports}'. Usa números de "
                "1 a 65535 separados por comas, por ejemplo "
                "'22,80,443'."
            )
    return ports


# ---------------------------------------------------------------------------
# Dependencias
# ---------------------------------------------------------------------------

def check_dependencies():
    """Comprueba que Nmap y python-nmap estén disponibles.

    Devuelve True si todo está bien. Si falta algo, muestra
    instrucciones claras de instalación y termina con exit 1.
    """
    if shutil.which("nmap") is None:
        print(
            "Error: no se encontró el programa 'nmap' en el sistema.\n"
            "Instálalo primero:\n"
            "  Debian/Ubuntu:  sudo apt update && sudo apt install nmap\n"
            "  macOS:          brew install nmap\n"
            "  Windows:        descarga Nmap desde https://nmap.org/download.html\n"
            "                  y añádelo al PATH.",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        import nmap  # noqa: F401
    except ImportError:
        print(
            "Error: no está instalada la librería 'python-nmap'.\n"
            "Instálala con:\n"
            "  pip install -r requirements.txt\n"
            "  # o bien:\n"
            "  pip install python-nmap",
            file=sys.stderr,
        )
        sys.exit(1)

    return True


# ---------------------------------------------------------------------------
# Escaneo
# ---------------------------------------------------------------------------

def scan_network(target, ports=None):
    """Escanea la red con Nmap y devuelve una lista de hosts.

    Cada host es un dict con:
        hostname, ip, mac, state,
        protocols: {proto: [{port, state, service}, ...]}

    Sin --ports usa solo descubrimiento de hosts (-sn).
    Con --ports usa detección de servicios (-sV -p <ports>).
    No usa variables globales.
    """
    import nmap

    scanner = nmap.PortScanner()
    if ports:
        arguments = f"-sV -p {ports}"
    else:
        arguments = "-sn"

    scanner.scan(target, arguments=arguments)

    hosts = []
    for host in scanner.all_hosts():
        info = scanner[host]
        hostname = info.hostname() or ""
        # python-nmap devuelve un objeto con .hostname()/.state() y
        # acceso dict para 'addresses' y protocolos.
        try:
            mac_raw = info["addresses"].get("mac")
        except Exception:
            mac_raw = None
        mac = mac_raw.upper() if mac_raw else None

        protocols = {}
        for proto in info.all_protocols():
            ports_list = []
            for port in sorted(info[proto].keys()):
                entry = info[proto][port]
                ports_list.append(
                    {
                        "port": int(port),
                        "state": entry.get("state", ""),
                        "service": entry.get("name", ""),
                    }
                )
            protocols[proto] = ports_list

        hosts.append(
            {
                "hostname": hostname,
                "ip": host,
                "mac": mac,
                "state": info.state(),
                "protocols": protocols,
            }
        )

    return hosts


def loading_simulation():
    """Pequeña animación de 'Escaneando...'."""
    print("Escaneando", end="")
    for _ in range(5):
        time.sleep(0.5)
        print(".", end="", flush=True)
    print()


# ---------------------------------------------------------------------------
# Salida por pantalla
# ---------------------------------------------------------------------------

def print_hosts(hosts):
    """Imprime cada host una sola vez, con su MAC, estado y puertos."""
    if not hosts:
        print(colored(
            "\nNo se encontraron dispositivos en el segmento de red indicado.",
            "red",
        ))
        return

    print(colored("\n*--- Dispositivos encontrados:\n", "green"))

    for i, host in enumerate(hosts):
        print(colored(SEPARATOR, "green"))
        print(colored(f"* Dispositivo #{i + 1} *", "green"))
        print(colored(f"Nombre:        {host.get('hostname') or ''}", "yellow"))
        print(colored(f"Dirección IP:  {host.get('ip', '')}", "yellow"))
        mac = host.get("mac")
        print(colored(
            f"Dirección MAC: {mac if mac else 'No disponible'}", "yellow"
        ))
        print(colored(f"Estado:        {host.get('state', '')}", "yellow"))

        protocols = host.get("protocols") or {}
        if protocols:
            print(colored("\n* Protocolos *", "green"))
            for proto, ports_list in protocols.items():
                print(colored(f"\tProtocolo: {proto}", "yellow"))
                for entry in ports_list:
                    service = entry.get("service") or ""
                    extra = f"\tServicio: {service}" if service else ""
                    print(colored(
                        f"\t\tPuerto: {entry.get('port')}\t"
                        f"Estado: {entry.get('state')}{extra}",
                        "yellow",
                    ))
        else:
            print(colored("\tPuertos abiertos: ninguno detectado", "yellow"))

    print(colored(SEPARATOR, "green"))
    print(colored(f"\nTotal de dispositivos encontrados: {len(hosts)}", "green"))


# ---------------------------------------------------------------------------
# Guardado de resultados
# ---------------------------------------------------------------------------

def _default_output_name(fmt):
    """Nombre por defecto: resultado_escaneo_YYYYMMDD_HHMMSS.<ext>"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"resultado_escaneo_{timestamp}.{fmt}"


def _resolve_output_path(output, fmt):
    """Resuelve la ruta de salida para un formato dado.

    Si no se da --output, usa el nombre por defecto con fecha/hora.
    Si se da, usa su stem y cambia la extensión al formato.
    """
    if output:
        return Path(output).with_suffix(f".{fmt}")
    return Path(_default_output_name(fmt))


def save_txt(hosts, target, output_path):
    """Guarda TODOS los hosts en TXT, uno por uno.

    A diferencia del script original, escribe cada host aunque no
    tenga puertos abiertos (antes solo se escribía dentro del
    bucle de puertos).
    """
    path = Path(output_path)
    scanned_at = datetime.now().astimezone().isoformat()
    lines = []
    lines.append("Brynet - Resultado del escaneo de red")
    lines.append(f"Objetivo: {target}")
    lines.append(f"Fecha: {scanned_at}")
    lines.append(f"Total de dispositivos: {len(hosts)}")
    lines.append(SEPARATOR)
    lines.append("")

    for i, host in enumerate(hosts):
        lines.append(f"Dispositivo #{i + 1}")
        lines.append(f"Nombre: {host.get('hostname') or ''}")
        lines.append(f"Dirección IP: {host.get('ip', '')}")
        lines.append(
            f"Dirección MAC: {host.get('mac') or 'No disponible'}"
        )
        lines.append(f"Estado: {host.get('state', '')}")
        protocols = host.get("protocols") or {}
        if protocols:
            for proto, ports_list in protocols.items():
                lines.append(f"Protocolo: {proto}")
                for entry in ports_list:
                    service = entry.get("service") or ""
                    extra = f"\tServicio: {service}" if service else ""
                    lines.append(
                        f"Puerto: {entry.get('port')}\t"
                        f"Estado: {entry.get('state')}{extra}"
                    )
        else:
            lines.append("Puertos abiertos: ninguno detectado")
        lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def save_json(hosts, target, output_path):
    """Guarda los resultados en JSON con metadatos del escaneo."""
    path = Path(output_path)
    data = {
        "tool": TOOL_NAME,
        "version": __version__,
        "target": target,
        "scanned_at": datetime.now().astimezone().isoformat(),
        "total_hosts": len(hosts),
        "hosts": hosts,
    }
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def save_results(hosts, target, fmt="txt", output=None):
    """Guarda los resultados según --format y devuelve las rutas.

    fmt: 'txt', 'json' o 'both'.
    output: ruta base opcional (--output). Sin ella se usa el
    nombre por defecto con fecha y hora.
    """
    fmt = (fmt or "txt").lower()
    if fmt not in ("txt", "json", "both"):
        raise ValueError(
            f"Formato no válido: '{fmt}'. Usa txt, json o both."
        )

    written = []
    if fmt in ("txt", "both"):
        written.append(save_txt(hosts, target, _resolve_output_path(output, "txt")))
    if fmt in ("json", "both"):
        written.append(save_json(hosts, target, _resolve_output_path(output, "json")))
    return written


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    """Construye el parser de argumentos."""
    parser = argparse.ArgumentParser(
        prog="BRYNET",
        description=(
            "Brynet — escanea dispositivos en una red local con Nmap. "
            "Solo escanea redes que te pertenecen o para las que tienes "
            "autorización."
        ),
        epilog="Ejemplo: python3 brynet.py 192.168.1.0/24 --ports 22,80,443",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="IP, red CIDR o rango, p. ej. 192.168.1.5, 192.168.1.0/24 o 192.168.1.1-20",
    )
    parser.add_argument(
        "--ports",
        default=None,
        help="Puertos a escanear con detección de servicios, p. ej. 22,80,443",
    )
    parser.add_argument(
        "--format",
        dest="format",
        choices=["txt", "json", "both"],
        default="txt",
        help="Formato de salida (por defecto: txt)",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Ruta base del archivo de salida (sin ella se usa resultado_escaneo_YYYYMMDD_HHMMSS)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Permitir objetivos que no son redes privadas (bajo tu responsabilidad)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Desactivar los colores en la salida",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Salida mínima: sin banner ni animación de escaneo",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{TOOL_NAME} {__version__}",
    )
    return parser


def main(argv=None):
    """Punto de entrada. Devuelve el código de salida."""
    global _NO_COLOR

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.no_color:
        _NO_COLOR = True

    if not args.quiet:
        improved_banner()

    # Compatibilidad con el script original: si no hay objetivo,
    # se pide por teclado.
    target = args.target
    if target is None:
        try:
            target = input("Ingrese el rango IP: ").strip()
        except KeyboardInterrupt:
            print("\nEscaneo cancelado por el usuario.", file=sys.stderr)
            return 130
        if not target:
            print(
                "Error: no se indicó ningún objetivo.",
                file=sys.stderr,
            )
            return 2

    # 1. Validar el objetivo antes de hacer nada más.
    try:
        target = validate_target(target)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    # 1b. Validar --ports antes de escanear.
    try:
        args.ports = validate_ports(args.ports)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    # 2. Por defecto solo redes privadas.
    try:
        private = is_private_target(target)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if not private and not args.force:
        print(
            f"Error: el objetivo '{target}' no es una red privada.\n"
            "Brynet solo escanea redes privadas por defecto "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).\n"
            "Si es tu red y tienes autorización, repite con --force.",
            file=sys.stderr,
        )
        return 2

    # 3. Dependencias (Nmap + python-nmap).
    check_dependencies()

    start = time.time()
    if not args.quiet:
        print(
            f"\nBuscando dispositivos presentes en la red "
            f"del rango IP indicado: {target}"
        )
        loading_simulation()

    # 4. Escaneo.
    try:
        hosts = scan_network(target, ports=args.ports)
    except KeyboardInterrupt:
        print("\nEscaneo cancelado por el usuario.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Error durante el escaneo: {exc}", file=sys.stderr)
        return 1

    elapsed = time.time() - start

    # 5. Salida por pantalla.
    print_hosts(hosts)

    # 6. Guardado.
    try:
        written = save_results(
            hosts, target, fmt=args.format, output=args.output
        )
    except Exception as exc:
        print(f"Error al guardar los resultados: {exc}", file=sys.stderr)
        return 1

    for path in written:
        print(colored(
            f"\nResultados guardados en '{path}'.", "green"
        ))

    print(colored(
        f"\nTiempo total del escaneo: {elapsed:.2f} segundos.", "green"
    ))
    print(colored(
        "\nGracias por usar este Script. Hasta pronto, bye. :)", "green"
    ))
    print(colored("Brynet por oqidi3.\n", "yellow"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nEscaneo cancelado por el usuario.", file=sys.stderr)
        sys.exit(130)
