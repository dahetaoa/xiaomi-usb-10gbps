简体中文 | [English](README.en.md)

# xiaomi-usb-10gbps

面向高通平台小米与Redmi机型的USB 3.2 Gen 2（10Gbps）解锁模块，支持KernelSU（含SukiSU Ultra / KernelSU-Next）、APatch与Magisk

**适用对象**：已获取Root权限的高通平台小米/Redmi手机用户

## 功能

- **设备树硬件自检**：刷入与启动时自动解析本机设备树，核验高通 `dwc3` 控制器、10Gbps PHY参数与中继芯片配置，原生已开启10Gbps、仅USB 2.0或硬件不满足条件的机型直接跳过
- **跨内核动态合成**：不内置针对单一系统的预编译驱动，而是结合本机内核镜像、`dwc3-msm.ko` 与系统模块ABI现场提取符号与指令偏移并动态合成匹配模块，系统OTA更新后自动重新合成
- **单向与双向限速适配**：根据设备树实际限速形态自动切换策略，覆盖仅限制OTG主机模式的机型（SM8850 / SM8750）以及主机与设备双向限速的机型（SM8650）
- **启动熔断与无痕卸载**：加载前写入启动守卫，若启动异常或超时则在下次开机自动熔断跳过；支持在Root管理器中通过Action热卸载，禁用或卸载后恢复原厂行为

## 机型支持

以下机型基于官方ROM内核与设备树实测验证，其他高通平台机型在刷入时自动审计硬件能力，不满足条件时安全跳过

| 系列 | 机型 | 代号 | 平台 | 状态 |
| --- | --- | --- | --- | --- |
| Redmi K90 | Redmi K90 Pro Max | `myron` | SM8850 | 支持（OTG 10Gbps解锁） |
| 小米17 | 小米17 | `pudding` | SM8850 | 支持（OTG 10Gbps解锁） |
| 小米17 | 小米17 Pro | `pandora` | SM8850 | 支持（OTG 10Gbps解锁） |
| 小米17 | 小米17 Pro Max | `popsicle` | SM8850 | 支持（OTG 10Gbps解锁） |
| 小米17 | 小米17 Max | `byron` | SM8850 | 支持（OTG 10Gbps解锁） |
| 小米17 | 小米17 Ultra | `nezha` | SM8850 | 原生10Gbps（自动跳过） |
| 小米15 | 小米15 | `dada` | SM8750 | 支持（OTG 10Gbps解锁） |
| 小米15 | 小米15 Pro / Ultra | `haotian / xuanyuan` | SM8750 | 原生10Gbps（自动跳过） |
| Redmi K80 | Redmi K80 Pro | `miro` | SM8750 | 硬件USB 2.0（自动跳过） |
| 小米14 | 小米14 | `houji` | SM8650 | 支持（双向限速解锁） |
| 其他 | 联发科平台机型 | — | MediaTek | 不支持（自动跳过） |

## 安装与使用

### 从Releases安装

1. 前往 [Releases](https://github.com/dahetaoa/xiaomi-usb-10gbps/releases) 下载最新的 `xiaomi-usb-10gbps-*.zip`
2. 在KernelSU、APatch或Magisk管理器中选择该压缩包刷入，等待端侧审计与合成完成后重启手机

### 源码构建

在Linux或macOS环境下安装 `zig`（或 `aarch64-linux-musl-gcc` / `aarch64-linux-gnu-gcc`）后克隆仓库并运行构建脚本，产物位于 `dist/`

```bash
git clone https://github.com/dahetaoa/xiaomi-usb-10gbps.git
cd xiaomi-usb-10gbps
./scripts/build.sh
```

### 日常操作与排查

- **开机自动生效**：系统启动后校验产物清单并自动加载合成模块，检测到系统OTA或内核变化时自动重新审计并合成
- **手动触发**：在Root管理器的模块列表中点击 **Action（操作）** 可即时启停解锁模块，并在熔断后清除状态重新启用
- **查看状态与日志**：检查 `/data/adb/modules/xiaomi_usb_10g/state/` 下的 `ko_status` 与 `boot.log`
- **立即停用并恢复**：点击 **Action（操作）** 即可卸载模块并在下次插拔USB设备后恢复5Gbps，或在管理器中禁用/卸载模块后重启手机

## 目录结构

```text
xiaomi-usb-10gbps/
├── module/                # 可刷入模块脚本（customize/post-fs-data/service/action/uninstall）
├── src/                   # 设备树审计、内核ABI解析与动态模块合成源码
├── scripts/               # 语法校验、交叉编译与模块打包脚本
└── .github/workflows/     # GitHub Actions自动构建与Release发布流程
```

## 注意事项

- 模块启用 `skip_mount`，不修改 `system`、`boot`、`vendor_dlkm` 或 `dtbo` 分区内容
- 达到10Gbps协商速率需搭配支持USB 3.2 Gen 2（10Gbps）的数据线与硬盘盒等外设
- 硬件10Gbps解锁对OTG外接UASP移动固态硬盘立即生效，连接电脑使用 `adb` 或MTP时的实际传输速率还受Android用户态FunctionFS分块传输机制影响
