#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright (c) 2026 oqidi3
# Brynet is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free
# Software Foundation, version 3. See LICENSE.
"""
Brynet 2.1.0 — Escáner de dispositivos en una red local con Nmap.

Creado por oqidi3.

Qué hace:
    Escanea un rango de red local (IP, CIDR o rango) y muestra los
    dispositivos activos, con su hostname, IP, MAC, estado y, si se
    piden, sus puertos y servicios abiertos. Guarda los resultados
    en TXT y/o JSON.

    Cuando se piden puertos, cada equipo activo se escanea en
    paralelo con un límite de trabajadores (--workers) y una pequeña
    pausa entre arranques (--delay), para terminar más rápido sin
    saturar la red. Los resultados por equipo se guardan en una
    caché local con vigencia (--cache-ttl minutos): si vuelves a
    escanear lo mismo dentro de ese tiempo, Brynet reutiliza el
    resultado guardado en vez de reescanear. Usa --no-cache para
    forzar un escaneo nuevo.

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
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

__version__ = "2.1.0"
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
# Caché de resultados
# ---------------------------------------------------------------------------
#
# Idea: si acabas de escanear un equipo, no tiene caso volver a
# escanearlo a los pocos minutos. Cada resultado por equipo se
# guarda en un JSON local con su hora; mientras no pase la
# vigencia (--cache-ttl), se reutiliza. La llave incluye los
# puertos pedidos, porque escanear 22,80 no es lo mismo que
# escanear 443.

DEFAULT_CACHE_FILE = Path.home() / ".brynet_cache.json"
DEFAULT_CACHE_TTL = 3600  # segundos (60 minutos)
_cache_lock = threading.Lock()


def _cache_key(ip, ports):
    return f"{ip}|{ports or ''}"


def load_cache(cache_file=None):
    """Lee la caché del disco. Si no existe o está dañada, devuelve {}."""
    path = Path(cache_file) if cache_file else DEFAULT_CACHE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_cache(cache, cache_file=None):
    """Guarda la caché en disco de forma atómica (temporal + renombrar)."""
    path = Path(cache_file) if cache_file else DEFAULT_CACHE_FILE
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        tmp.write_text(
            json.dumps(cache, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        tmp.replace(path)
    except OSError:
        # La caché es una ayuda, no un requisito: si no se puede
        # escribir, el escaneo sigue sin ella.
        pass


def get_cached_host(cache, ip, ports, ttl=DEFAULT_CACHE_TTL, now=None):
    """Devuelve el host guardado si sigue vigente; si no, None."""
    entry = cache.get(_cache_key(ip, ports))
    if not entry:
        return None
    now = time.time() if now is None else now
    if now - entry.get("cached_at", 0) > ttl:
        return None
    return entry.get("host")


def store_cached_host(cache, host, ports, now=None):
    """Guarda (o actualiza) el resultado de un host en la caché."""
    now = time.time() if now is None else now
    with _cache_lock:
        cache[_cache_key(host["ip"], ports)] = {
            "cached_at": now,
            "host": host,
        }


def prune_cache(cache, ttl=DEFAULT_CACHE_TTL, now=None):
    """Quita de la caché las entradas vencidas."""
    now = time.time() if now is None else now
    vencidas = [
        key for key, entry in cache.items()
        if now - entry.get("cached_at", 0) > ttl
    ]
    for key in vencidas:
        del cache[key]
    return cache


# ---------------------------------------------------------------------------
# Escaneo
# ---------------------------------------------------------------------------

def _host_from_scanner(scanner, host):
    """Convierte un host de python-nmap al dict que usa Brynet."""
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

    return {
        "hostname": hostname,
        "ip": host,
        "mac": mac,
        "state": info.state(),
        "protocols": protocols,
    }


def _nmap_scan(target, arguments):
    """Corre Nmap sobre un objetivo y devuelve la lista de hosts."""
    import nmap

    scanner = nmap.PortScanner()
    scanner.scan(target, arguments=arguments)
    return [_host_from_scanner(scanner, h) for h in scanner.all_hosts()]


def scan_host(ip, ports=None):
    """Escanea un solo equipo. Devuelve su dict o None si no responde."""
    arguments = f"-sV -p {ports}" if ports else "-sn"
    hosts = _nmap_scan(ip, arguments)
    return hosts[0] if hosts else None


def _ip_sort_key(host):
    try:
        return int(ipaddress.ip_address(host["ip"]))
    except ValueError:
        return 0


def scan_network(
    target,
    ports=None,
    workers=8,
    delay=0.05,
    use_cache=True,
    cache_ttl=DEFAULT_CACHE_TTL,
    cache_file=None,
    verbose=False,
):
    """Escanea la red con Nmap y devuelve una lista de hosts.

    Cada host es un dict con:
        hostname, ip, mac, state,
        protocols: {proto: [{port, state, service}, ...]}

    Sin --ports usa solo descubrimiento de hosts (-sn), en una
    sola pasada de Nmap.

    Con --ports primero descubre qué equipos están activos y
    luego escanea los puertos de cada uno en paralelo, con un
    máximo de `workers` escaneos a la vez y una pausa de `delay`
    segundos entre arranques, para no saturar la red. Los
    resultados por equipo se reutilizan desde la caché local
    mientras sigan vigentes (cache_ttl segundos), salvo que
    use_cache sea False.
    """
    # Objetivo de una sola IP: escaneo directo, como antes.
    es_ip_unica = "/" not in target and "-" not in target
    if not ports or es_ip_unica:
        arguments = f"-sV -p {ports}" if ports else "-sn"
        return _nmap_scan(target, arguments)

    # 1. Descubrimiento: ¿qué equipos están activos?
    activos = _nmap_scan(target, "-sn")
    if not activos:
        return []

    cache = load_cache(cache_file) if use_cache else {}
    if use_cache:
        prune_cache(cache, ttl=cache_ttl)

    resultados = {}
    pendientes = []
    desde_cache = 0
    for host in activos:
        guardado = (
            get_cached_host(cache, host["ip"], ports, ttl=cache_ttl)
            if use_cache
            else None
        )
        if guardado is not None:
            # La MAC/hostname del descubrimiento son los más
            # recientes; los puertos vienen de la caché.
            combinado = dict(guardado)
            combinado["hostname"] = host["hostname"] or guardado.get("hostname", "")
            combinado["mac"] = host["mac"] or guardado.get("mac")
            combinado["state"] = host["state"]
            resultados[host["ip"]] = combinado
            desde_cache += 1
        else:
            pendientes.append(host)

    # 2. Escaneo de puertos en paralelo, con límite.
    if pendientes:
        workers = max(1, min(workers, len(pendientes)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futuros = {}
            for host in pendientes:
                futuros[pool.submit(scan_host, host["ip"], ports)] = host
                if delay > 0:
                    # Arranques escalonados: no todos los escaneos
                    # pegan a la red en el mismo instante.
                    time.sleep(delay)
            for futuro in as_completed(futuros):
                base = futuros[futuro]
                try:
                    escaneado = futuro.result()
                except Exception:
                    escaneado = None
                if escaneado is None:
                    # Si el escaneo de puertos falla, al menos se
                    # reporta el equipo como activo.
                    escaneado = base
                else:
                    escaneado["hostname"] = (
                        escaneado["hostname"] or base["hostname"]
                    )
                    escaneado["mac"] = escaneado["mac"] or base["mac"]
                resultados[base["ip"]] = escaneado
                if use_cache:
                    store_cached_host(cache, escaneado, ports)

    if use_cache:
        save_cache(cache, cache_file)

    if verbose and desde_cache:
        print(
            f"({desde_cache} equipo(s) desde caché, "
            f"{len(pendientes)} escaneado(s) de nuevo)"
        )

    return sorted(resultados.values(), key=_ip_sort_key)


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
        "--workers",
        type=int,
        default=8,
        help="Máximo de equipos escaneados en paralelo al pedir puertos (por defecto: 8)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.05,
        help="Pausa en segundos entre el arranque de cada escaneo, para no saturar la red (por defecto: 0.05)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="No reutilizar resultados guardados; escanear todo de nuevo",
    )
    parser.add_argument(
        "--cache-ttl",
        type=int,
        default=60,
        help="Minutos que un resultado guardado sigue vigente en caché (por defecto: 60)",
    )
    parser.add_argument(
        "--cache-file",
        default=None,
        help="Ruta del archivo de caché (por defecto: ~/.brynet_cache.json)",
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
        hosts = scan_network(
            target,
            ports=args.ports,
            workers=max(1, args.workers),
            delay=max(0.0, args.delay),
            use_cache=not args.no_cache,
            cache_ttl=max(0, args.cache_ttl) * 60,
            cache_file=args.cache_file,
            verbose=not args.quiet,
        )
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
