#!/bin/sh
# Build do VORTEX em C: otimizado + strip (simbolos fora, binario enxuto).
set -e
cd "$(dirname "$0")"
gcc -O3 -s -Wall -Wno-missing-field-initializers -o vortex vortex.c -pthread -lssl -lcrypto
gcc -O3 -s -Wall -o olho olho.c -lm
echo "[+] vortex pronto ($(du -h vortex | cut -f1))"
echo "[+] olho pronto ($(du -h olho | cut -f1))"
