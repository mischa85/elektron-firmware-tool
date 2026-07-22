# elektron-firmware-tool

An unofficial C tool to inspect and modify Elektron instrument OS files
(`.syx`). Not affiliated with or endorsed by Elektron.

## What it does

An OS `.syx` is a SysEx transport wrapping a container of compressed sections.
The tool can:

- **inspect**: report the layers and check the stored checksums
- **decompress**: write each section out as a raw file
- **modify**: replace a section (or set the version string) and recompute the
  checksums so the rebuilt `.syx` stays consistent

Container formats: ELE3, ELE2, ELEK, AD, and the older pre-ELE
(Machinedrum / Monomachine).

## Build

```sh
make
```

## Usage

```
elektron-firmware-tool -i <in.syx>                              report every layer
elektron-firmware-tool -i <in.syx> [-d N]... -o <outdir>        decompress sections
elektron-firmware-tool -i <in.syx> -c N <file>... [-V VER] -o <out.syx>   rebuild
```

`-h` lists all options.

## Notes

Intended for inspection, interoperability, research, preservation, and
owner-controlled experimentation with devices you own and firmware copies you
have lawfully obtained. This repository contains no Elektron firmware. Do not
redistribute original or modified Elektron firmware images, and comply with
applicable law and licence terms. Flashing modified firmware may render a
device unusable.

## License

MIT. See [LICENSE](LICENSE).
