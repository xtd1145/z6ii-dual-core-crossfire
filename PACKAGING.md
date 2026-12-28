# Z62 Dual-Core Crossfire Documentation & Asset Pack (2026-12-15)

## Contents
- `DUAL_CORE_CROSSFIRE_SUMMARY.md`: Complete technical summary of Nikon Z 6II Dual-EXPEED 6 (MAS + SLA) cross-core offloading, `Z62S` v3 protocol over IMBS `class 7`, `V36-ABC-LL` split Q31 inference, P0/P1 burst split, safety invariants, and verification gates.
- `docs/`: Original design notes, dual-engine handshake logs, dual-NOR boot & chip layout research, `SIDELOAD_SPEC.md`, and `AGENTS.md`.
- `src/`: Core MAS/SLA cross-core C/H sources and quantized weight blobs (`slave_z62s/` and `mas_plugin/`).
- `tools/`: Build scripts, Q31 asset generator, Unicorn/QEMU verification suites, and read-only `0xF032` telemetry probes.
- `evidence/`: 5 passing 4-core QEMU E2E gate reports (`qemu_v35lp_*.json`) and `V36-ABC-LL` Q31 deployment evaluation report.
- `binaries/`: Lightweight SD-card sideload artifacts (`Z62APP.BIN`, `Z62SLA.BIN`, `sla_host.bin`).
- `CHECKSUMS.txt`: SHA-256 manifest for every file in this archive.

## Safety & Sideload-First Notice
- Per `docs/AGENTS.md`, this package intentionally **excludes** full flashed firmware containers (`Z6_2_0170*.bin` / `*_nor.bin`) and 8.8 MB QEMU SLA ROM images.
- Compatible MAS SD-loader host firmware:
  - v1 (field baseline): `Z6_2_0170_sdhost.bin` SHA-256 `fe19de28f2b0ad3e402bc0c0e6a7d483e15a77ce1e199eab5425c8c74f1c5cf0`
  - v2 (scatter-zero fix): `Z6_2_0170_sdhost.bin` SHA-256 `00b5c36004da2f551b369cf5e54bcb1e6093163e5c74a1ca8ad5dd5084864a21`
- Missing/invalid `B:\Z62SLA.BIN` leaves both MAS and SLA IMBS callbacks 100% stock.

## Integrity Verification (PowerShell / Python)
```powershell
python -c "import hashlib, pathlib; bad=[l for l in pathlib.Path('CHECKSUMS.txt').read_text().splitlines() if l.strip() and hashlib.sha256(pathlib.Path(l.split('  ',1)[1]).read_bytes()).hexdigest()!=l.split('  ',1)[0]]; assert not bad, bad; print('ALL CHECKSUMS OK')"
```

## Standalone Worker & SLA Host Build (requires Zig + Capstone)
```powershell
python -c "import pathlib, shutil, subprocess, sys; p=pathlib.Path('src/slave_z62s'); shutil.copy('tools/build_z62s.py', p/'build_z62s.py'); subprocess.run([sys.executable, str(p/'build_z62s.py'), '--output-dir', 'out_check'], check=True)"
```
