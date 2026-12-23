# Historial de cambios (Changelog)

## 2.1.0 — 2026-12-23

- Escaneo de puertos en paralelo: con --ports, cada equipo activo
  se escanea con un máximo de trabajadores simultáneos
  (--workers, 8 por defecto) y arranques escalonados (--delay,
  0.05 s), para terminar más rápido sin saturar la red.
- Caché local de resultados por equipo (~/.brynet_cache.json)
  con vigencia configurable (--cache-ttl, 60 minutos por
  defecto): repetir un escaneo reutiliza lo guardado.
  --no-cache fuerza un escaneo nuevo y --cache-file cambia la
  ruta de la caché.

## 2.0.0 — 2026-11-28

- Descubrimiento de hosts con Nmap (-sn) y detección de servicios
  con --ports (-sV).
- Guarda todos los hosts encontrados, incluso los que no tienen
  puertos abiertos (corrige un bug del script original, que solo
  guardaba hosts dentro del bucle de puertos).
- Validación del objetivo antes de escanear: IP, CIDR o rango.
- Por defecto solo permite redes privadas; --force para otros
  objetivos bajo tu responsabilidad.
- Salida en TXT, JSON o ambas, con nombres de archivo con fecha
  y hora.
- Colores opcionales con termcolor y --no-color.
- Manejo limpio de errores y de Ctrl+C (código de salida 130).
- Interfaz por línea de comandos con argparse.

## 1.0.0 — versión original (NELE)

- Primera versión: escaneo de red local con Nmap, salida por
  pantalla y guardado en TXT.
