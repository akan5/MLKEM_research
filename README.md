# MLKEM_research

A prototype for measuring how much ML-KEM-768 key material remains in process memory after the key is destroyed, with and without memory zeroization.

Licence: MIT (see LICENSE).

## Experiment design

One run of the test harness generates one ML-KEM-768 key pair with liboqs, performs encapsulation and decapsulation, destroys the secret objects and waits while process memory is dumped with `gcore`.

| | Dump right after destruction | Dump after 60 s of ordinary heap activity |
|---|---|---|
| zeroization (`OQS_MEM_secure_free`) | cell 1 | cell 2 |
| no zeroization (`free`) | cell 3 | cell 4 |

The default plan is 100 key pairs per destruction mode, so each cell holds 100 memory dumps.

## Files

| File | Purpose |
|---|---|
| `check.c` | Build check: ML-KEM-768 key generation, encapsulation, decapsulation |
| `harness.c` | Test harness for one run (one key pair, one destruction mode) |
| `run_prototype.sh` | Series of runs with two `gcore` dumps per run |
| `analyze.py` | Searches each dump for fragments of the known secret objects |
| `summarize.py` | Per-cell summary with 95% Wilson and bootstrap intervals |

## Requirements

Ubuntu 24.04 LTS, for example in a VirtualBox VM (the kit has been tested on a separate Ubuntu 24.04 host), with:

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build gdb git python3
```

## Build

liboqs 0.17.0 is built with ML-KEM-768 only, without OpenSSL, as a static library. The build type RelWithDebInfo gives `-O2`.

```bash
git clone https://github.com/akan5/MLKEM_research.git ~/MLKEM_research
cd ~/MLKEM_research
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768" \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DBUILD_SHARED_LIBS=OFF \
  -DCMAKE_INSTALL_PREFIX=$HOME/MLKEM_research/oqs
ninja -C liboqs/build && ninja -C liboqs/build install

OQS="-I$HOME/MLKEM_research/oqs/include -L$HOME/MLKEM_research/oqs/lib -loqs"
gcc -O2 -Wall -Wextra -o check check.c $OQS
gcc -O2 -Wall -Wextra -o harness harness.c $OQS
./check
```

Expected output of `./check`:

```
liboqs 0.17.0, ML-KEM-768: ek 1184 B, dk 2400 B, ct 1088 B, shared secrets match
```

## Run

`gcore` needs permission to trace the process, so the series runs under `sudo`.

```bash
sudo N=5 WAIT=10 bash run_prototype.sh    # short trial run, about a minute
sudo bash run_prototype.sh                # full plan: N=100, WAIT=60, PARALLEL=4
python3 analyze.py runs
python3 summarize.py runs/results.csv runs
```

The full plan takes about 50 minutes with `PARALLEL=4` (about 25 minutes with `PARALLEL=8`) and about 200 MB of dumps. Environment variables: `N` (key pairs per mode), `WAIT` (seconds between dumps), `PARALLEL` (concurrent runs), `CHURN` (1 enables simulated heap activity, 0 disables it), `OUT` (output directory).

## Outputs

- `runs/<mode>/<NNN>/`: reference `dk.bin` and `ss.bin`, dumps `core_t0` and `core_t60`, harness output. These contain test keys and are excluded by `.gitignore`.
- `runs/runs.tsv`: one line per run with its status.
- `runs/env.txt`: kernel, OS, gcc, glibc, gdb, CPU, virtualization type, SHA-256 of the harness binary and run parameters.
- `runs/results.csv`: one line per dump.
- `runs/summary.md`, `runs/summary.csv`: per-cell summary.

## What is measured

The decapsulation key of ML-KEM-768 is `dk = dk_PKE || ek || H(ek) || z` (FIPS 203). For each dump, `analyze.py` reports:

- `dkpke_share`, `dkpke_full`: the share of 16-byte blocks of `dk_PKE` (1152 bytes, the encoded secret vector ŝ) found in the dump, and whether `dk_PKE` is present in one piece;
- `z_share`, `z_full`: the same for the implicit-rejection value `z` (32 bytes, 8-byte blocks);
- `ss_share`, `ss_full`: the same for the shared secret (32 bytes, 8-byte blocks);
- `shat16_share`: an exploratory search for ŝ in unpacked form (16-bit coefficients in [0, q)).

The public key `ek` is not searched. A block counts as found wherever it appears in the dump, so stray copies count as residue.

## Reproducibility

- liboqs tag 0.17.0, commit 53cad902c0e2b9104de2497c0cf2c86d1f6a2b83; ML-KEM from mlkem-native commit d1b2fe782888bdb761a50336012923180be7f502 (as listed in liboqs `docs/algorithms/kem/ml_kem.yml`).
- Keys come from the operating system's random number generator, so single runs are not bit-for-bit repeatable. The per-cell proportions and their confidence intervals are the reproducible result.
- The bootstrap in `summarize.py` uses a fixed seed, so the summary is identical for the same `results.csv`.

## Limitations

- Process memory only (`gcore`); no physical memory images, no remanence decay, no hardware implementations or trusted execution environments.
- Simulated heap activity allocates buffers of 16 to 8191 bytes with a log-uniform size distribution, so small heap chunks such as the one holding the 32-byte shared secret are reused too. It is a synthetic load, not a model of any real application; residue lifetime under real workloads may differ.
- One library, one optimisation level (`-O2`), one platform per series.
