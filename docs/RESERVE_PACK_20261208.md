# Nikon Z 6II (C 1.70) 技术储备总档（2026-12-08）

> 本文件固化本阶段全部经反汇编与真机 `0xF032` 实测验证的架构、地址、数据与未合入整包的技术储备，防止上下文压缩或会话切换造成任何知识丢失。
> 适用固件：`eg1850_mas_01700`（`MAS_BASE = 0x10020000`）+ `eg1850_sla_01700`（`SLA_BASE = 0x10020000`）。

---

## 1. Dual EXPEED 6 主从核架构与真机实测账本

- **硬件拓扑**：2+2 非对称双 SoC（背面 128 MB NOR = `MAS cpu0/1`，正面 128 MB NOR = `SLA cpu2/3`），地址空间隔离，共享 Transport 基址 `0x20134910`（对端视图 `+0x8000` → `0x2013C910`）。
- **SLA 完整 IPC 通道表（`0x10067768`，上限 `cmp r5, #0xB` 即 `class 0..10`）**：
  - `class 0..2`：`FILSV`（`0x100630F8`）
  - `class 3 / 4`：`BAC2ES`（`0x1012A688` / `0x1012A69E`）；`0x1012EF08..1E` 证实 `class 3/op 25` 写单全局槽 `[r2+0x20]`，因此必须维持 1-deep 许可。
  - `class 5 / 6`：`STLFMT` 写卡 / RAM 输出（`0x10135AC0` / `0x10135AC6`）
  - `class 7`：`IMBS`（`0x100CA592`）
  - **`class 8 / 9 / 10`：原厂完全空闲未注册**（无 `BCvProcessService` / `AfService` 句柄，路径 A 排除）。
- **真机 48 MHz `CNTPCT` 实测数据（已落地于 `B:\Z62APP.BIN`）**：
  - **P0（16 MiB DMA 大分块，基于真机 `0xC18AA4AC` remap slot 3 = `512 MiB` 与 `0x105BF104` 2D DMA）**：`T_precap_copy` 从 **`49.95 ms`** 压降至 **`13.39~14.86 ms`**（最低 `1.39 ms`，提速 **3.36×**）。
  - **P1（256 槽 / `1,280 MiB` 跨池异步后缓冲环 `post_buffer=1`）**：将慢速 SD 卡全按后 `2,673 ms/帧` 的同步写卡阻塞降至 **`0`**（64/64 帧零阻塞），双核分工实测为 MAS 43% + SLA 57%（各 ~6.5 fps 交错合流 ~13–14 fps）。
  - **MAS 双核 AI-AF（`AFH1`）**：真机实证原厂 60 Hz FDSV 与框发布全跑 `CPU1`，侧载 `af_replay_worker` 跑 `CPU0`（`disjoint_turns > 1900`, `shared_turns = 0`），自适应 8 切片单帧 **`67~70 ms`**，0 超时。

---

## 2. 技术储备 A：P2 `Z62S` 从核 `class 10` 侧载宿主（待 QEMU 双 NOR 验真）

- 设计文档与协议头：`work/z6ii_precapture/slave_z62s/Z62S_DESIGN.md`、`z62s_protocol.h`。
- `eg1850_sla_01700` 已验证落点：
  - 连续全零尾洞：`0x10888278..0x1088C4C0`（`16,968 B`）
  - 原生通道注册：`0x100677B4`（挂空闲 `class 10`）；原生发送：`0x100677E2`
- 无 `class 10` 消息时 100% 原厂；可由 MAS 侧载流式下发 AI 推理或奇数帧 `JPEG_ENC` 算子到 SLA RAM。

---

## 3. 技术储备 B：GB2312 一二级（6,763 字）HIF v1 全字库重建（待整包/侧载落地）

- **运行时动态字库表（免刷整包方案）**：
  - `eg1850_mas_01700` 的 24 个 HIF v1 字体指针表在 `0x10C10BBC`、大小表在 `0x10C10C1C`（`face 2 = 0x109E7E1E`，306,954 B 简体中文子集）。
  - 开机由 `0x10637C44` 调用 **`0x1074032E(ptr_table)`** 与 **`0x10740342(size_table)`** 存入可写 DRAM，渲染器经 `0x10740336(face)` / `0x1074034A(face)` 动态查表。
  - 可直接生成 `B:\Z62FONT.BIN`（GB2312 一二级 6,763 字 HIF v1）由 `B:\Z62APP.BIN` 读入 RAM 后动态替换 `face 2` 指针，零刷机且可逆。
- **整包 ROM 空间回收（合入整包方案）**：
  - 已证实 3 组逐字节重复的 HIF 字体副本：`face 5 = face 4`（75,028 B）、`face 8 = face 7`（159,632 B）、`face 12 = face 11`（55,133 B），合计可直接回收 **`289,793 B`** 空间。
- **字形验证工具**：离线可用 Unicorn 调用原厂 `0x105A560C / 0x105A5BF6 / 0x105A6410 / 0x105A6428` 对任意自建 HIF 做 100% 真 ROM 渲染验证。

---

## 4. 技术储备 C：纯 C90 RAW & Sony IMX410 35 模式传感器架构

- **硅片上限（QHY410C Pro / Sony IMX410CQK 官方实证）**：
  - 12-bit 全画幅 `6072×4056` 高达 **`40.58 fps`**（`~1,000 MP/s`），14-bit 高达 `19.2 fps`，内置 11/12/14-bit ADC 与 8-lane SLVS-EC。
  - 核算：FX 四合一 C60（365.8 MP/s）、DX C45 RAW（464.8 MP/s）、DX 4K C60（523.3 MP/s）、4K C90（746.5 MP/s，11/12-bit ROI）均在硅片能力内。
- **Z 6II 35 模式架构（`0x10327CEE` / `0x1032968E`，窗口表 `0x119933DC`）**：
  - `cat 3`（`0x00..0x0F`）：静态拍照；`cat 4`（`0x10..0x1C`）：高速连续读出；`cat 0`（`0x1D..0x20`）：特殊高速模式。
  - 真机四模式只读 `0xF032` 差分已归档于 `work/z6ii_precapture/sif_captures/`：
    - `0xC1867EF4`：`0x1A` = FX 照片 LV、**`0x16` = DX 4K 60p（`3936×2216`）**、**`0x13` = FX 1080p 120p**。
- **纯 C90 RAW 路线（技术储备）**：以 `mode 0x16` 缩短 `VMAX`（需用户同意后用 `dist/split/Z6_2_0170_events_sif_auto.bin` 抓取 `0x1032C9CC` 实时入参）→ `SIF -> IDMAC` 零拷贝直写 `Pool 0x50 + 0x00`（~1.7 GiB，可存 90~160 帧）→ 松手后后台拼 4 KB 标准 `.DNG` 头顺序写卡。

---

## 5. 当前活跃主线：硬件 `JPEG_CODEC` + `JPEG_ENC` 双引擎高速 JPEG 链

- **已真机跑通的统一硬件编码 API**：`0x102B457F(req_48b)`（参数解包 `0x102B4F30`，回调 `0x102B452E`）。
  - `req+0x0C = 0` → `JPEG_CODEC`（`0x103C8E34/ECE`），实测 `384×256 NV12`：**`4.07 ms`**, `18,973 B`, `sig=0xDBFFD8FF`。
  - `req+0x0C = 1` → `JPEG_ENC`（`0x102E6D7C/DAC`），实测 `384×256 NV12`：**`4.24 ms`**, `19,882 B`, `sig=0xDBFFD8FF`。
- **存储与 UI 底座已就绪**：256 槽 / `1,280 MiB`（`512 MiB JPEG + 768 MiB RAW`，跨 `0x0f/0x50/0x2c` 池）+ 机内 0 缺字中文模式切换 UI（`pre_capture_jpeg_menu.h` `view == 4`）。
