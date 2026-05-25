# Don't Look Up Go

This repository contains a native Go rewrite of the original Python
`dontlookup.py` DVB-S2 capture parser. The rewrite keeps the Python tool's CLI
shape and output conventions while avoiding the Kaitai/Python hot path for
faster full-capture parsing.

## Attribution

This project is a rewrite of the original Don't Look Up Python tool. The
original project is licensed under the MIT License with the copyright notice
`Copyright (c) 2025 Annie Dai`; that notice is preserved in `LICENSE`.

## Build

```bash
go build -o dontlookup ./cmd/dontlookup
```

## Run

Run every parser:

```bash
./dontlookup captured_data/10932-H-5000-2min.ts -p all
```

Run one parser:

```bash
./dontlookup captured_data/10932-H-5000-2min.ts -p dvbs2-ip
```

Run multiple parsers:

```bash
./dontlookup captured_data/10932-H-5000-2min.ts -p dvbs2-ip -p dvbs2-mpegts
```

Outputs are written to `output/`, matching the original Python parser's file
naming style. The generated `.ip.pcap` files can be opened in Wireshark.

## Supported Parsers

- `dvbs2-ip`
- `dvbs2-rev-ip`
- `dvbs2-mpegts`
- `dvbs2-mpegts-crc`
- `dvbs2-mpegts-newtec`
- `dvbs2-gse-stdlen-split-ip`
- `dvbs2-gse-stdlen-std-ip`
- `dvbs2-gse-len2-split-ip`
- `dvbs2-gse-len2-std-ip`
- `all`

## Test

```bash
go test ./cmd/dontlookup
```
