[简体中文](README.md) | English

# xiaomi-usb-10gbps

A USB 3.2 Gen 2 (10Gbps) unlocker module for Qualcomm-based Xiaomi and Redmi devices, supporting KernelSU (including SukiSU Ultra / KernelSU-Next), APatch, and Magisk

**Target audience**: Rooted Qualcomm Xiaomi / Redmi phone users

## Features

- **Device-Tree Hardware Audit**: Inspects the live device tree during installation and boot to verify Qualcomm `dwc3` controller support, 10Gbps PHY tuning, and redriver presence, automatically skipping native 10Gbps, USB 2.0-only, or uncalibrated hardware
- **Cross-Kernel Dynamic Synthesis**: Ships no hardcoded per-ROM `.ko` binaries; extracts kernel ABI metadata and instruction offsets directly from the local boot image, `dwc3-msm.ko`, and system modules to synthesize a matching module on device, rebuilding automatically after OTA updates
- **Single-Role & Dual-Role Cap Adaptation**: Selects the matching unlock mode from the device tree, covering both OTG host-only capped devices (SM8850 / SM8750) and dual-role 5Gbps capped devices (SM8650)
- **Boot Safeguard & Clean Uninstall**: Arms a boot guard before loading and trips a crash fuse if boot is interrupted or times out; supports live unload via the root manager's Action button and restores stock behavior on disable or uninstall

## Supported Devices

Verified against official ROM kernels and device trees; other Qualcomm models are audited automatically on install and skipped safely when hardware checks do not match

| Series | Model | Codename | Platform | Status |
| --- | --- | --- | --- | --- |
| Redmi K90 | Redmi K90 Pro Max | `myron` | SM8850 | Supported (OTG 10Gbps unlock) |
| Xiaomi 17 | Xiaomi 17 | `pudding` | SM8850 | Supported (OTG 10Gbps unlock) |
| Xiaomi 17 | Xiaomi 17 Pro | `pandora` | SM8850 | Supported (OTG 10Gbps unlock) |
| Xiaomi 17 | Xiaomi 17 Pro Max | `popsicle` | SM8850 | Supported (OTG 10Gbps unlock) |
| Xiaomi 17 | Xiaomi 17 Max | `byron` | SM8850 | Supported (OTG 10Gbps unlock) |
| Xiaomi 17 | Xiaomi 17 Ultra | `nezha` | SM8850 | Native 10Gbps (auto-skipped) |
| Xiaomi 15 | Xiaomi 15 | `dada` | SM8750 | Supported (OTG 10Gbps unlock) |
| Xiaomi 15 | Xiaomi 15 Pro / Ultra | `haotian / xuanyuan` | SM8750 | Native 10Gbps (auto-skipped) |
| Redmi K80 | Redmi K80 Pro | `miro` | SM8750 | Hardware USB 2.0 (auto-skipped) |
| Xiaomi 14 | Xiaomi 14 | `houji` | SM8650 | Supported (dual-role 10Gbps unlock) |
| Other | MediaTek models | — | MediaTek | Unsupported (auto-skipped) |

## Installation & Usage

### Install from Releases

1. Download the latest `xiaomi-usb-10gbps-*.zip` from [Releases](https://github.com/dahetaoa/xiaomi-usb-10gbps/releases)
2. Flash the zip in KernelSU, APatch, or Magisk Manager, wait for on-device audit and synthesis to finish, and reboot

### Build from Source

Install `zig` (or `aarch64-linux-musl-gcc` / `aarch64-linux-gnu-gcc`) on Linux or macOS, clone the repository, and run the build script; output files are written to `dist/`

```bash
git clone https://github.com/dahetaoa/xiaomi-usb-10gbps.git
cd xiaomi-usb-10gbps
./scripts/build.sh
```

### Usage & Troubleshooting

- **Automatic on Boot**: Verifies the synthesized manifest and loads the module at boot, automatically re-auditing and rebuilding when a kernel or OTA change is detected
- **Manual Trigger**: Tap **Action** in your root manager's module list to toggle the module live or clear a tripped boot fuse and re-enable
- **Logs & Status**: Inspect `ko_status` and `boot.log` under `/data/adb/modules/xiaomi_usb_10g/state/`
- **Disable & Restore**: Tap **Action** to unload immediately (stock 5Gbps applies on the next USB attach), or disable/uninstall the module in your manager and reboot

## Directory Structure

```text
xiaomi-usb-10gbps/
├── module/                # Flashable module scripts (customize/post-fs-data/service/action/uninstall)
├── src/                   # Device-tree audit, kernel ABI analysis, and dynamic module synthesizer source
├── scripts/               # Syntax validation, cross-compilation, and zip packaging script
└── .github/workflows/     # GitHub Actions build and release workflow
```

## Notes

- Uses `skip_mount` and never modifies `system`, `boot`, `vendor_dlkm`, or `dtbo` partitions
- Reaching a 10Gbps link requires a USB 3.2 Gen 2 (10Gbps) capable cable and peripheral or enclosure
- Unlocking hardware 10Gbps takes immediate effect on OTG external UASP SSDs, while PC `adb` and MTP transfer rates also depend on Android userspace FunctionFS chunking
