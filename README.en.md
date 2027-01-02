[简体中文](README.md) | English

# xiaomi-usb-10gbps

A USB 3.2 Gen 2 (10Gbps) unlocker module for Qualcomm-based Xiaomi and Redmi devices. Supports KernelSU (including SukiSU Ultra and KernelSU-Next), APatch, and Magisk.

**For users with a rooted Qualcomm-based Xiaomi or Redmi phone.**

## Features

- **Device tree hardware checks**\
  During installation and boot, the module reads the device tree to check the Qualcomm DWC3 controller, 10Gbps PHY parameters, and redriver configuration. Devices that already have 10Gbps enabled, only support USB 2.0, or do not meet the requirements are skipped.
- **Module generation for the installed kernel**\
  The package does not include drivers precompiled for a specific system. At boot, it reads the phone's kernel image, `dwc3-msm.ko`, and system module ABI, then extracts symbols and instruction offsets to generate a matching module. This process runs again after an OTA update or kernel change.
- **Support for different speed limits**\
  The module selects a strategy based on the device tree configuration. It supports both of the following cases.
  - Devices with a limit only in OTG host mode, such as those based on SM8850 or SM8750
  - Devices with limits in both host and device modes, such as those based on SM8650
- **Boot protection and module unloading**\
  The module records the boot state before loading. If loading fails or times out, it is skipped on the next boot. You can also unload it using `Action` in the root manager. Disabling or uninstalling the module restores the system's original behavior.

## Supported devices

The following devices have been checked against official ROM kernels and device trees. Other Qualcomm devices undergo hardware checks during installation and are skipped if they do not meet the requirements.

| Series | Model | Codename | Platform | Status |
| --- | --- | --- | --- | --- |
| Redmi K90 | Redmi K90 Pro Max | myron | SM8850 | Supports OTG 10Gbps unlock |
| Xiaomi 17 | Xiaomi 17 | pudding | SM8850 | Supports OTG 10Gbps unlock |
| Xiaomi 17 | Xiaomi 17 Pro | pandora | SM8850 | Supports OTG 10Gbps unlock |
| Xiaomi 17 | Xiaomi 17 Pro Max | popsicle | SM8850 | Supports OTG 10Gbps unlock |
| Xiaomi 17 | Xiaomi 17 Max | byron | SM8850 | Supports OTG 10Gbps unlock |
| Xiaomi 17 | Xiaomi 17 Ultra | nezha | SM8850 | 10Gbps already enabled, automatically skipped |
| Xiaomi 15 | Xiaomi 15 | dada | SM8750 | Supports OTG 10Gbps unlock |
| Xiaomi 15 | Xiaomi 15 Pro / Ultra | haotian / xuanyuan | SM8750 | 10Gbps already enabled, automatically skipped |
| Redmi K80 | Redmi K80 Pro | miro | SM8750 | USB 2.0-only hardware, automatically skipped |
| Xiaomi 14 | Xiaomi 14 | houji | SM8650 | Supports unlocking both host and device modes |
| Other | MediaTek devices | — | MediaTek | Unsupported, automatically skipped |

## Installation and usage

### Install from Releases

1. Download the latest `xiaomi-usb-10gbps-*.zip` from [Releases](https://github.com/dahetaoa/xiaomi-usb-10gbps/releases).
2. Select and flash the ZIP in KernelSU, APatch, or Magisk Manager.
3. Wait for the hardware checks and module generation to finish, then reboot the phone.

### Build from source

On Linux or macOS, install `zig`, `aarch64-linux-musl-gcc`, or `aarch64-linux-gnu-gcc`, then run the following commands.

```bash
git clone https://github.com/dahetaoa/xiaomi-usb-10gbps.git
cd xiaomi-usb-10gbps
./scripts/build.sh
```

The generated module package is saved to `dist/`.

## Everyday use and troubleshooting

- **Loading at boot**\
  At boot, the module checks the generated files against their manifest and loads the kernel module. If it detects an OTA update or kernel change, it repeats the checks and generates a new module.
- **Manual enable and disable**\
  Tap `Action` in the root manager's module list to enable or disable the module. If boot protection has caused it to be skipped, the same action clears that state and enables it again.
- **Status and logs**\
  Check the files in this directory.
  ```plaintext
  /data/adb/modules/xiaomi_usb_10g/state/
  ```
  The main files are listed below.
  ```plaintext
  ko_status
  boot.log
  ```
- **Disabling and restoring stock behavior**\
  Tap `Action` to unload the module. The system returns to 5Gbps after the USB device is disconnected and reconnected. You can also disable or uninstall the module in the root manager, then reboot the phone.

## Directory structure

```plaintext
xiaomi-usb-10gbps/
├── module/                # Module scripts
├── src/                   # Device tree checks, kernel ABI parsing, and module generation source
├── scripts/               # Syntax checks, cross-compilation, and packaging scripts
└── .github/workflows/     # GitHub Actions build and release workflows
```

## Notes

- The module uses `skip_mount` and does not modify the `system`, `boot`, `vendor_dlkm`, or `dtbo` partitions.
- Negotiating a 10Gbps link requires a cable, enclosure, and storage device that support USB 3.2 Gen 2 (10Gbps).
- For external UASP SSDs connected over OTG, unlocking directly affects the negotiated USB link speed.
- When connected to a computer using ADB or MTP, transfer speed is also affected by Android's userspace FunctionFS transfer chunking.
