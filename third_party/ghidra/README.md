# Ghidra decompiler

The decompiler of [Ghidra](https://github.com/NationalSecurityAgency/ghidra),
which DroidDbg uses to read a function's machine code back as C. It is
licensed under the Apache License 2.0: see `LICENSE` and `NOTICE`, copied
from Ghidra unchanged.

Taken from Ghidra's `master` at commit
`22a486da46cb5c5a5404e2264c3fbc6e0e36b76e`.

## What is here

- `cpp/` holds the sources of the decompiler library from
  `Ghidra/Features/Decompiler/src/decompile/cpp`, unchanged: the files its
  `libdecomp` is built from and the headers they include. Its console, its
  test programs, the Sleigh compiler and the parts that need GNU BFD are left
  out. `crates/decomp/build.rs` compiles every `.cc` file in it.
- `spec/` holds the processor descriptions for the instruction sets
  DroidDbg debugs, x86-64, AArch64 and 32-bit ARM with Thumb
  (`ARM8_le`), from
  `Ghidra/Processors/{x86,AARCH64,ARM}/data/languages`. The `.ldefs`, `.pspec`
  and `.cspec` files are copies. Each `.sla` file is the compiled form of the
  processor's `.slaspec`, made with Ghidra's own Sleigh compiler.
- `spec/ARMneon.sinc.patch` is the one change made to those sources, applied
  to `ARM/data/languages/ARMneon.sinc` before `ARM8_le` was compiled. Ghidra
  hands the constant of a vector `vmov` on as memory to be read at the
  address the constant gives, which this decompiler shows as just that:
  clearing sixteen bytes came out as
  `*(int *)((undefined [16])0x0 + (undefined [16])0x4)`. With the change the
  constant is handed on as the value it is.

## Updating

Copy the same files from a newer Ghidra, apply `spec/ARMneon.sinc.patch` to
its `ARMneon.sinc` (`patch -p1` in the directory the file is in), then compile the three `.slaspec`
files (`x86-64`, `AARCH64`, `ARM8_le`) again with the Sleigh compiler of that same version (`make sleigh_opt`
in the directory `cpp/` comes from, then `sleigh_opt <file>.slaspec`): a
`.sla` file is only read by the decompiler it was compiled for.
