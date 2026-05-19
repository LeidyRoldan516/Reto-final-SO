# Reto Final 

Editor de archivos para Linux/C que integra el pipeline:

- texto en memoria en el editor,
- compresion RLE primero,
- encriptacion simetrica en memoria despues,
- escritura por `write()` en bloques o `mmap`,
- apertura inversa descifrar + descomprimir,
- benchmark comparando modo clasico, solo compresion y compresion + encriptacion.

## Que demuestra este proyecto

Este trabajo cumple el enfoque del reto final:

1. La compresion ocurre antes que el cifrado, para no destruir la redundancia antes de reducirla.
2. La clave no esta hardcodeada: se pide por consola.
3. La clave temporal se limpia de memoria al terminar de usarla.
4. El benchmark produce una comparacion analitica de tamanio y tiempos.

## Estructura del archivo `.r3c`

El archivo generado no guarda texto plano. Guarda:

1. `FileHeader` binario.
2. Payload comprimido con RLE.
3. Payload cifrado con XTEA-CBC cuando aplica.

Campos relevantes del header:

- `magic`: `R3C1`
- `version`
- `algorithm` (1 = RLE, 2 = RLE + XTEA-CBC)
- `page_size`
- `original_size`
- `compressed_size`
- `encrypted_size`
- `checksum`
- `iv`

## Compilar y ejecutar

```bash
cd "/home/leidy/Documentos/1. EAFIT/SEPTIMO SEMESTRE 2026-1/Sistemas operativos/Reto 3 complimir"
make
./editor_r3
```

## Flujo de prueba recomendado

1. Opcion `1`: escribir o pegar texto en memoria y terminar con `:wq`.
2. Opcion `3` o `4`: guardar comprimido + cifrado en un archivo `.r3c`.
3. Opcion `5`: abrir ese archivo con la misma clave y verificar restauracion.
4. Opcion `6`: ejecutar benchmark para generar la tabla comparativa.

## Benchmark y evidencia

Antes de correr el benchmark, carga texto suficiente en memoria. Para una prueba repetible puedes usar un archivo grande con contenido repetitivo:

```bash
yes "linea de prueba" | head -n 50000 > sample.txt
```

Dentro del programa:

- opcion `1` para cargar texto,
- opcion `6` para el benchmark,
- escribe la clave cuando se solicite.

La salida del benchmark crea:

- `benchmark_plano.txt`
- `benchmark_comprimido.r3c`
- `benchmark_cifrado.r3c`
- `benchmark_results.md`

## Capturas de evidenicia del funcionamiento del programa
<img width="921" height="549" alt="image" src="https://github.com/user-attachments/assets/1247d599-72e4-437f-9b6f-307e78c4ee03" />

<img width="921" height="303" alt="image" src="https://github.com/user-attachments/assets/f98345f5-aabd-4b31-a66a-65ec9104d003" />

## benchmark
<img width="921" height="742" alt="image" src="https://github.com/user-attachments/assets/698d878e-6d33-4583-815b-a86e20204c56" />

<img width="921" height="337" alt="image" src="https://github.com/user-attachments/assets/b2fb858d-4719-4d54-bd70-39e0b1105857" />

## Notas tecnicas

- La implementacion usa RLE + XTEA-CBC en memoria.
- La clave se borra de memoria al terminar de usarla.
- El formato de archivo contiene `iv`, tamanios y checksum para validar la carga.

