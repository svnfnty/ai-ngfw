# eBPF / XDP Early Packet Filter (Phase 10 Research)

`xdp_blocklist_lab.c` demonstrates dropping explicitly blocklisted IPv4 sources at the XDP hook before Linux `sk_buff` allocation.

## Compilation (Ubuntu 24.04 / Cloud Gateway VM with `clang`, `llvm`, `libbpf-dev`)

```bash
clang -O2 -g -target bpf -c gateway/xdp/xdp_blocklist_lab.c -o xdp_blocklist_lab.o
```

Note: Virtualized container veth/WSL2 interfaces may run XDP in generic (`xdpgeneric`) mode rather than native NIC driver mode; benchmark throughput on the target cloud VM NIC.

