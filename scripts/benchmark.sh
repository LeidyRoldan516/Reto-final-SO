#!/usr/bin/env bash
set -euo pipefail

if [[ ! -x ./editor_r3 ]]; then
  echo "Compilando..."
  make
fi

echo "Ejecuta manualmente el editor y guarda un archivo .r3c para medir con strace/time/perf."
echo "Ejemplos:"
echo "  strace -c ./editor_r3"
echo "  /usr/bin/time -v ./editor_r3"
echo "  perf stat ./editor_r3"
