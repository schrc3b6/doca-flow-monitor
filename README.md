# DOCA Flow Monitor

Ever trying to monitor traffic that exceeds the capabilities of the linux
kernel? 

With DOCA Flow you can match traffic on L3 & L4 Protocol fields and monitor
them (packet count & transmitted bytes) on supported NVIDIA ConnextX and
bluefield series.

## Usage

```
meson setup build
ninja -C build
sudo ./build/doca_flow_monitor -- --help
sudo ./build/doca_flow_monitor -- -l 70 -r pci/0000:03:00.0,pf0vf-1 -i 100000 -t 65 -s
```
