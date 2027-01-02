简体中文 | [English](README.en.md)

# xiaomi-usb-10gbps

面向高通平台小米与 Redmi 机型的 USB 3.2 Gen 2（10Gbps）解锁模块，支持 KernelSU（包括 SukiSU Ultra、KernelSU-Next）、APatch 和 Magisk。

**适用对象**：已获取 Root 权限的高通平台小米或 Redmi 手机用户。

## 功能

- **设备树硬件检查**\
  刷入和启动时读取设备树配置，检查高通 DWC3 控制器、10Gbps PHY 参数和中继芯片配置。硬件已经支持 10Gbps、仅支持 USB 2.0，或不满足条件时，模块会跳过处理。
- **根据本机内核生成模块**\
  模块不包含针对单个系统的预编译驱动。启动时读取本机内核镜像、`dwc3-msm.ko` 和系统模块 ABI，提取符号与指令偏移后生成匹配的模块。系统 OTA 或内核发生变化后，会重新执行这一过程。
- **适配不同的限速方式**\
  根据设备树配置选择对应策略，支持以下情况：
  - 仅限制 OTG 主机模式的机型，例如 SM8850、SM8750
  - 同时限制主机和设备模式的机型，例如 SM8650
- **启动保护与模块卸载**\
  模块加载前会写入启动状态。加载失败或超时后，下次开机会自动跳过模块。也可以通过 Root 管理器中的 `Action` 卸载模块，禁用或卸载后恢复系统原有行为。

## 机型支持

以下机型已根据官方 ROM 内核和设备树进行测试。其他高通平台机型在刷入时会检查硬件配置，不满足条件时自动跳过。

| 系列 | 机型 | 代号 | 平台 | 状态 |
| --- | --- | --- | --- | --- |
| Redmi K90 | Redmi K90 Pro Max | myron | SM8850 | 支持 OTG 10Gbps 解锁 |
| 小米 17 | 小米 17 | pudding | SM8850 | 支持 OTG 10Gbps 解锁 |
| 小米 17 | 小米 17 Pro | pandora | SM8850 | 支持 OTG 10Gbps 解锁 |
| 小米 17 | 小米 17 Pro Max | popsicle | SM8850 | 支持 OTG 10Gbps 解锁 |
| 小米 17 | 小米 17 Max | byron | SM8850 | 支持 OTG 10Gbps 解锁 |
| 小米 17 | 小米 17 Ultra | nezha | SM8850 | 已支持 10Gbps，自动跳过 |
| 小米 15 | 小米 15 | dada | SM8750 | 支持 OTG 10Gbps 解锁 |
| 小米 15 | 小米 15 Pro / Ultra | haotian / xuanyuan | SM8750 | 已支持 10Gbps，自动跳过 |
| Redmi K80 | Redmi K80 Pro | miro | SM8750 | 硬件仅支持 USB 2.0，自动跳过 |
| 小米 14 | 小米 14 | houji | SM8650 | 支持双向限速解锁 |
| 其他 | 联发科平台机型 | — | MediaTek | 不支持，自动跳过 |

## 安装与使用

### 从 Releases 安装

1. 前往 [Releases](https://github.com/dahetaoa/xiaomi-usb-10gbps/releases)，下载最新的 `xiaomi-usb-10gbps-*.zip`
2. 在 KernelSU、APatch 或 Magisk 管理器中选择该压缩包并刷入
3. 等待硬件检查和模块生成完成，然后重启手机

### 源码构建

在 Linux 或 macOS 环境中安装 `zig`，也可以使用 `aarch64-linux-musl-gcc` 或 `aarch64-linux-gnu-gcc`，然后运行：

```bash
git clone https://github.com/dahetaoa/xiaomi-usb-10gbps.git
cd xiaomi-usb-10gbps
./scripts/build.sh
```

生成的模块位于 `dist/`。

## 日常操作与排查

- **开机加载**\
  系统启动后检查产物清单并加载生成的模块。检测到 OTA 或内核变化时，会重新检查并生成模块。
- **手动启停**\
  在 Root 管理器的模块列表中点击 `Action`，可以启用或停用模块。模块因启动保护而跳过后，也可以通过此操作清除状态并重新启用。
- **查看状态和日志**\
  检查以下目录中的文件：
  ```plaintext
  /data/adb/modules/xiaomi_usb_10g/state/
  ```
  主要文件包括：
  ```plaintext
  ko_status
  boot.log
  ```
- **停用并恢复系统行为**\
  点击 `Action` 卸载模块。下次重新插拔 USB 设备后，系统会恢复到 5Gbps。也可以在 Root 管理器中禁用或卸载模块，然后重启手机。

## 目录结构

```plaintext
xiaomi-usb-10gbps/
├── module/                # 模块脚本
├── src/                   # 设备树检查、内核 ABI 解析和模块生成源码
├── scripts/               # 语法检查、交叉编译和打包脚本
└── .github/workflows/     # GitHub Actions 构建和 Release 流程
```

## 注意事项

- 模块使用 `skip_mount`，不会修改 `system`、`boot`、`vendor_dlkm` 或 `dtbo` 分区
- 要协商到 10Gbps，需要同时使用支持 USB 3.2 Gen 2（10Gbps）的数据线、硬盘盒和存储设备
- 对 OTG 外接 UASP 移动固态硬盘，解锁会直接影响 USB 协商速率
- 连接电脑使用 ADB 或 MTP 时，实际传输速度还会受到 Android 用户态 FunctionFS 分块传输机制影响
