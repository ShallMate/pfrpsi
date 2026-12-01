# P^2FRPSI

## Build

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

## Run

```bash
# Default end-to-end test (n=4096, d=5, S3R formula, OT Beaver triples)
./build/pfrpsi

# S3R_t threshold mode
./build/pfrpsi --mode threshold --threshold 2 --logn 12 --beaver ot

# Large-scale benchmark (n=2^20, d=5, VOLE-PFRPSI)
./build/pfrpsi --logn 20 --dnum 5 --protocol vole --beaver trusted --threads 8

# Show all options
./build/pfrpsi --help
```
