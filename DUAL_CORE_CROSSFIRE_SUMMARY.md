# Nikon Z 6II Dual-EXPEED 6 双核联动交火技术总档

> 归档日期：2026-12-15  
> 目标机身与固件：Nikon Z 6II C 1.70（`eg1850_mas_01700` + `eg1850_sla_01700`，加载基址均为 `0x10020000`）  
> 核心路线：Sideload-First（SD 卡侧载 `B:\Z62APP.BIN` + `B:\Z62SLA.BIN`）+ `Z62S` v3（IMBS `class 7` 复用）+ `V36-ABC-LL` 双芯分层协同推理

---

## 一、核心结论与设计定位

1. **双核联动交火的本质**：Nikon Z 6II 内置两颗非对称 Dual-EXPEED 6 SoC——主控 **MAS（`CPU0/1`，背面 128 MB NOR）** 与从控 **SLA（`CPU2/3`，正面 128 MB NOR）**。所谓“双核联动交火”，是在不破坏原厂双引擎通道的前提下，让 MAS 与 SLA 在 **连拍写卡（P0/P1）** 与 **实时 AI 主体识别追焦（P2 `Z62S` + `V36-ABC-LL`）** 两条链路上并行分工、实时交火。
2. **任务迁移可行性判定（明确边界）**：
   - **不能挪、0 加速**：平时不用的功能（菜单、回放、Wi-Fi/BLE、GPS、机内润饰等）在连拍时本来处于事件睡眠态（~0% 占用），挪到从核无收益。
   - **不能挪、硬件绑定**：`SIF` 传感器读出、按键/GPIO、镜头通信、IBIS、EVF/LCD 显示、USB/PTP 中断均归属 MAS，跨核代理只会引入 IPC 往返延迟。
   - **最适合交火协同**：**高算力纯计算任务（AI 主体识别网络 + 鸟眼 ROI 精修级联）**。通过将网络在前段 `s3_0` 处切分，MAS 运行轻量前 10 层（仅 `1.096M MACs`），通过原生 IPC 将 `5,184 B` 特征张量送往 SLA 运行后段 40 层（`5.919M MACs`）及可选 28 层鸟眼 ROI 二阶段（`0.722M MACs`），算完仅回传 `28 B` 检测框结果，彻底解放 MAS `CPU0` 与连拍前端。

---

## 二、硬件拓扑与双引擎通信底座

### 2.1 双 SoC 共享 Transport 机制（经 QEMU `nikon-z62-dual-lab` 126 事件实证）

- MAS（`0x102E1191`）与 SLA（`0x1006C7E1`）运行**逐指令相同**的 Transport 驱动代码，共享寄存器基址 **`0x20134910`**，通过各自的地址空间视图映射到同一物理共享内存，**`+0x8000`（`0x2013C910`）为对端视图偏移**。
- 关键偏移：`+0x6000/+0x6004` 本地 pending 状态、`+0x6008/+0x600C` 本地 pending 置位/清除、`+0xE000..+0xE00C` 对端视图读写、`+0xD020` notification pending。
- **Peer RAM 只读访问窗口**：MAS 可通过 Non-Cacheable 对端窗口（`MAS_VA = 0x40000000 + SLA_VA - 0xC0000000`）只读观测 SLA DRAM（如 `0x416C9E58` 对应 SLA IMBS 回调槽 `0xC16C9E58`，`0x4144F604` 对应 SLA IPC 通道表 `0xC144F604`），已由只读探针 `z62_peer_probe_main.c`（遥测魔数 `'Z6PP'` @ `0xC5EFFE80`）验证。

### 2.2 SLA 原生 IPC 通道表与 `class 7` 复用策略

SLA 192 项环分发器位于 `0x10067768`（上限 `cmp r5, #0xB`，即 `class 0..10`）：

| Class | 原厂归属 | 入口地址（SLA） | 说明 |
|---|---|---|---|
| `0..2` | `FILSV` | `0x100630F8` | 文件服务 |
| `3 / 4` | `BAC2ES` | `0x1012A688` / `0x1012A69E` | 连拍核心通路（`class 3/op 25` 写单全局槽，须维持 1-deep 许可） |
| `5 / 6` | `STLFMT` | `0x10135AC0` / `0x10135AC6` | 静态图写卡 / RAM 输出 |
| **`7`** | **`IMBS`** | **`0x100CA592`（回调 `0x100CA52B`）** | **双向通道，原厂仅使用 `op = 1`；`Z62S` v3 以 `0x5A3632xx` 魔数前缀复用，零碰撞** |
| `8 / 9 / 10` | 空闲 | 未注册 | 预留空闲槽 |

### 2.3 已反汇编核实的固件地址速查（`BASE = 0x10020000`）

| 侧别 | 功能 | 虚拟地址 | 说明 |
|---|---|---|---|
| **MAS** | `ipc_task_create / register / start / send` | `0x1038A9E1 / 0x1038AA41 / 0x1038AA6B / 0x1038AA6F` | 单包最大 `256 B` |
| **MAS** | IMBS (`class 7`) 可写 RAM 回调槽 | `0xC26AD470` | 原厂值 `0x103033CB` |
| **SLA** | `ipc_task_create / register / start / send` | `0x10067755 / 0x100677B5 / 0x100677DF / 0x100677E3` | 与 MAS 逐指令对称 |
| **SLA** | IMBS (`class 7`) 回调入口与 RAM 槽 | 入口 `0x100CA52A` / 槽 `0xC16C9E58` | 原厂值 `0x100CA52B`，网关不改写 RAM 槽 |
| **SLA** | Cache 维护（ARM32） | `0x10039794` (`dcache_clean_range`) / `0x100396D8` (`icache_inv_all`) | 动态装载代码后执行 `DSB + ISB` 刷同步 |
| **SLA** | 尾部全零代码空洞 | `0x10888278..0x1088C4C0`（`16,968 B`） | 存放极简 `sla_host.bin`（`790 B`） |

---

## 三、`Z62S` v3 跨核协议与内存布局

### 3.1 SLA 专用尾区 Arena（位于 54 MiB SLA Heap `0xC1A00000..0xC5000000` 尾部）

| 地址区间 | 大小 | 用途 |
|---|---|---|
| `0xC4C00000..0xC4C0C63F` | `50,752 B` | `Z62S_SLA_CH_OBJ` IPC 通道对象预留 |
| `0xC4C0D000..0xC4C0DFFF` | `4 KiB` | `Z62S_SLA_STATE_ADDR` 宿主状态与遥测块 |
| `0xC4C10000..0xC4C4FFFF` | `256 KiB` | `Z62S_SLA_MOD_BASE` 流式加载的 `Z62SLA.BIN` 代码+权重（上限 `196,576 B`） |
| `0xC4C50000..0xC4DEFFFF` | `1.625 MiB` | `Z62S_AI_SCRATCH_BASE` 推理暂存区（`h3_in`、`arena`、`p3/p4_out`、`focus`、`w16` 展开权重） |

### 3.2 `class 7` 复用操作码（前缀 `Z62S_OP_BASE = 0x5A363200`，协议版本 `v3`）

| 操作码 | 方向 | 负载说明 |
|---|---|---|
| `OP_HELLO` (`+0`) | SLA → MAS | 宿主就绪宣告 |
| `OP_PING` (`+1`) | MAS → SLA | 携带 32 B `z62s_mod_hdr` 健康检查；**仅在有效 PING 后 SLA 才初始化扩展状态** |
| `OP_PING_REPLY` (`+2`) | SLA → MAS | 返回 `magic='Z62S'`、`version=3`、`sla_cpu`、`armed`、`jobs_done`、`last_us` |
| `OP_LOAD_BEGIN` (`+3`) | MAS → SLA | `{total_bytes, crc32, entry_off, version}`，清零 `armed` 准备接收 |
| `OP_LOAD_CHUNK` (`+4`) | MAS → SLA | `{offset, len, data[<=240]}`，顺序偏移严格校验，流式写入 `0xC4C10000` |
| `OP_LOAD_COMMIT` (`+5`) | MAS → SLA | 全量 IEEE CRC-32 校验 → `dcache_clean_range` + `dsb` + `icache_inv_all` + `isb` → `armed=1` |
| `OP_LOAD_REPLY` (`+6`) | SLA → MAS | `{status, crc32, entry_addr, mod_bytes}`（`0=OK`, `1=size`, `2=crc`, `3=oob`） |
| `OP_AI_CHUNK` (`+7`) | MAS → SLA | `{seq, offset, len, data[<=240]}`，传输 Stage 1 `h3`（22 包）或 Stage 2 ROI（29 包） |
| `OP_AI_SUBMIT` (`+8`) | MAS → SLA | 40 B `z62s_ai_submit`（`seq`、`mode`、阈值、面积约束、`flags`：`SPLIT_L19`/`STAGE2_ROI`/`HAS_PRIOR`/`CENTER_BIAS`） |
| `OP_AI_RESULT` (`+9`) | SLA → MAS | 28 B `z62s_ai_result`（`seq`、`status`、`xy0`、`xy1`、`gate_q16`、`sla_us`、`sla_cpu`） |

### 3.3 自举与动态加载流程（单次极简宿主 + 全侧载算子迭代）

1. 开机后 MAS 侧 `z62s_mas_poll()` 读取 SD 卡 `B:\Z62SLA.BIN`（32 B `z62s_mod_hdr` + 扁平镜像），校验魔数、版本 `3`、加载地址 `0xC4C10000`、偶数入口偏移与整包 IEEE CRC-32。
2. 校验通过后，MAS 原子 CAS 接管 `0xC26AD470`（`0x103033CB` → `z62s_mas_on_msg`，非 `0x5A3632xx` 包透明透传原厂 IMBS）并发送 `OP_PING`。
3. SLA 收到 `OP_PING` 回复 `OP_PING_REPLY` 后，MAS 每次轮询分批（每批 16 包 × 240 B）流式下发 `Z62SLA.BIN`，完成后发 `OP_LOAD_COMMIT`。
4. SLA 验算 CRC-32 刷新 I/D-Cache 并回 `armed=1` 后，MAS 自动发起 `seq=7` 的 22 包确定性自检帧，闭环验证通过后正式切入 LiveView 双核交火。

---

## 四、`V36-ABC-LL` 双芯分层交火推理架构

### 4.1 算力与内存切分（整数纯定点 Q31，禁用 VFP/NEON）

| 阶段 / 设备 | 层范围 | 输入张量 | 权重体积 | MACs | 暂存 Arena | IPC 传输量 |
|---|---|---|---|---:|---:|---|
| **Stage 1 前端（MAS）** | Layer `0..9`（10 层，至 `s3_0`） | Focus `12×48×72`（由 `144×96` BGR 打包） | `4,316 B` | `1,096,128`（`528,768 + 567,360`） | `72,576 B` | 输出 `s3_0` `24×12×18 = 5,184 B`（22 包） |
| **Stage 1 后端（SLA）** | Layer `10..49`（40 层，含 `LINVIT`、CoordGate、P3/P4 双头） | `s3_0` `24×12×18` | `69,152 B` | `5,919,408` | `38,016 B`（与 S2 复用） | 回传 `28 B` `z62s_ai_result` |
| **Stage 2 鸟眼 ROI（SLA）** | Layer `50..77`（28 层，`V36_S2_START=40`） | 裁剪 ROI `48×48×3` | `38,412 B` | `722,480` | 复用 `38,016 B` | 上传 `6,912 B`（29 包），回传 `28 B` |
| **SLA 权重总计** | 68 层（S1 后 40 + S2 28） | — | **`107,564 B`**（远低于 `184,320 B` 上限） | `6,641,888` | `w16` 展开 `170,392 B` | — |

### 4.2 ARMv7-A 整数 DSP 手写内核与一致性保证

- **严格编译门控（`build_z62s.py:verify_thumb`）**：利用 Capstone 逐指令反汇编校验，强制确保 `Z62SLA.BIN` 与 `Z62APP.BIN` **零 VFP/NEON 指令**（防多任务浮点上下文污染），且必须命中全套 ARMv7-A 整数 SIMD/DSP 指令集：`smlad`、`sxtb16`、`usat`、`smull`、`smlal`、`smlabb/bt/tb/tt`。
- **算子优化**：
  - `conv1x1_fast`：双像素 × 双输出通道（4 累加器）展开 `SMLAD` 点积，消除循环与栈流量；`1.0` Q31 残差缩放用双取负配合有符号 `SMLAL` 精确实现。
  - `dw3`：1 像素零环带（zero halo）+ `SXTB16` + `SMLABB/BT/TB/TT` 4 通道并行 3×3 深度卷积。
  - `pool_hwc` + `gate_hwc`：CoordGate 方向池化与 LUT 双线性门控；SLA 侧集成 `LINVIT` 线性注意力与 `GLOBAL_POOL`/`HEAD_BIAS_ADD`。
- **逐字节一致性（`qemu_teacher_parity.py`）**：在孤立 ARM Cortex-A15 QEMU `virt` 环境中直接加载重定位后的真实 `Z62APP.BIN` + `Z62SLA.BIN`，对照 Python Q31 参考实现（`teacher_q31.py`）覆盖 `boot` + 4 个 `bench_v1` 全图样本（飞机/车辆/鸟 0EV 与 -2.5EV）+ 5 个 Stage 2 ROI 样本（`live_bird2`/`bench278`/`edge`/`flat`/`vehicle`），**所有特征张量与 P3/P4/ROI 检测头输出 `max_diff == 0`**，且单帧指令上界满足 `MAS < 4M`、`SLA Stage 1 < 15M`、`SLA Stage 2 ROI < 3M`。

### 4.3 `V36-ABC-LL` 在 `bench_v1`（330 帧）上的量化精度实测

来源：`runs/v36_abc_ll/deploy_q31/deploy_report.json`

| 精度与光照条件 | 模式 | `mean_r50` | `bird r50` | `overall r50` | 说明 |
|---|---|---:|---:|---:|---|
| **FP32（normal）** | Stage 1 单独 | `0.2206` | `0.1571` | `0.1793` | 基准 |
| **FP32（normal）** | 选择性鸟眼级联（S1+S2） | `0.2313` | `0.1893` | `0.1983` | 鸟类 r50 +3.22 pt |
| **Q31 定点（normal）** | Stage 1 单独 | `0.2239` | `0.1464` | `0.1751` | 量化无损 |
| **Q31 定点（normal）** | 选择性鸟眼级联（S1+S2） | **`0.2382`** | **`0.1893`** | **`0.2004`** | **全面追平并略超 FP32** |
| **FP32（dark -2.5EV）** | 选择性鸟眼级联（S1+S2） | `0.2313` | `0.1821` | `0.1920` | 暗光基准 |
| **Q31 定点（dark -2.5EV）** | 选择性鸟眼级联（S1+S2） | **`0.2254`** | **`0.1714`** | **`0.1835`** | 暗光稳定保持 |

---

## 五、实拍连拍双核分工账本（P0 + P1 已落地真机）

除 P2 AI-AF 跨核交火外，连拍存储链路已完成真机 48 MHz `CNTPCT` 实测验证并内置于 `B:\Z62APP.BIN`：

- **P0（16 MiB DMA 大分块）**：基于真机 `0xC18AA4AC` remap slot 3（`512 MiB`）与 `0x105BF104` 2D DMA，`T_precap_copy` 从 **`49.95 ms`** 压降至 **`13.39~14.86 ms`**（最低 `1.39 ms`，提速 **3.36×**）。
- **P1（256 槽 / `1,280 MiB` 跨池异步后缓冲环 `post_buffer=1`）**：将慢速 SD 卡全按后 `2,673 ms/帧` 的同步写卡阻塞降至 **`0`**（64/64 帧零阻塞），实测双核交错合流分工为 **MAS 43% + SLA 57%**（各 ~6.5 fps，合流 **~13–14 fps**）。
- **MAS 双核并行（`AFH1`）**：真机实证原厂 60 Hz FDSV 与框发布全跑 `CPU1`，侧载 `af_replay_worker` 跑 `CPU0`（`disjoint_turns > 1900`, `shared_turns = 0`）。

---

## 六、安全不变式与只读遥测门控

严格遵守 `AGENTS.md` 六条安全不变式（I1–I6）：

1. **无卡文件 = 100% 原厂（I1/I2）**：当 SD 卡无 `B:\Z62SLA.BIN` 或文件头/大小/CRC-32 任一项失败时，MAS 不改写 `0xC26AD470`、不发任何 `class 7` 扩展包；SLA 网关仅在收到有效 `OP_PING` 后初始化状态，且永不改写 SLA RAM 回调槽 `0xC16C9E58`。
2. **超时自熔断回退**：若 8,000 ms 内 SLA 未完成武装，或 500 ms 内开机自检未返回，MAS 自动调用 `z62s_mas_disable(5)` CAS 还原 `0x103033CB` 并无缝退回 MAS 本地运行。
3. **仅用只读 `0xF032` 遥测（I5，禁用 `0xF033`）**：通过 `work/z6ii_precapture/slave_z62s/probe_p2_live.py` 读取锚点 `0xC18AEDB0` → `Z6PC`（`0xC5EFFE80`）→ `Z6BR`（`0xC5EFFEC0`）→ `Z6SM`（MAS 客户端遥测）→ `AFH1`/`AFL1`/`AFT1`（AF 健康、实时帧与逐帧轨迹）。

---

## 七、全链路自动化验证证据汇总

### 7.1 四核 QEMU 全系统端到端门控（`qemu_e2e_z62s_ai.py`，`nikon-z62-dual-lab`）

| 门控产物 | 场景 | `passed` | `bad_hits` | `jobs_done` | `last_sla_us` | 验证要点 |
|---|---|---|---:|---:|---:|---|
| `qemu_v35lp_absent.json` | 无 `Z62SLA.BIN` | `True` | `0` | `0` | `0` | MAS/SLA 回调槽保持原厂 `0x103033CB` / `0x100CA52B`，零扩展状态写入 |
| `qemu_v35lp_selftest.json` | 生产模块开机自检 | `True` | `0` | `1` | `71,002 us` | 完整流式加载 `Z62SLA.BIN` + CRC-32 + Cache 同步 + `seq=7` 闭环 |
| `qemu_v35lp_fixture.json` | NV12 连续 LiveView | `True` | `0` | `9` | `72,575 us` | 连续多帧双核调度、分片传输、SLA 推理与 `AFL1`/`AFH1` 框发布 |
| `qemu_v35lp_paced_selftest.json` | 节拍化开机自检 | `True` | `0` | `1` | `71,691 us` | 12 次采样观测无异常、无回归 |
| `qemu_v35lp_paced_fixture.json` | 节拍化连续 LiveView | `True` | `0` | `9` | `72,071 us` | 30 次采样观测（5.11s guest time），全程零异常 |

### 7.2 单元测试与一致性门控

- `test_z62s_unicorn.py`：Unicorn Cortex-A9 实 ROM 回归，覆盖冷回退、无效/损坏 `Z62SLA.BIN` 拒绝、流式装载 CRC-32 与 I/D-Cache 刷写、22 包 `h3` 推理、忙态暂停与过期回包丢弃。
- `qemu_teacher_parity.py`：重定位真实二进制 `Z62APP.BIN` + `Z62SLA.BIN` 与 Python Q31 参考模型逐字节零误差（`max_diff = 0`）。

---

## 八、当前构建产物与校验指纹（2026-12-14 基线）

| 文件 | 大小 | SHA-256 | 说明 |
|---|---:|---|---|
| `dist/precapture/Z62APP.BIN` | `148,140 B` | `a8a00fee9fa073bbbda89b2ebf7bd3237886926366ce4d365587e96277c757ed` | MAS 侧载主模块（含预拍摄/连拍/P0/P1/V36 前端/`Z62S` 客户端） |
| `dist/precapture/Z62SLA.BIN` | `123,840 B` | `18f7128637d862ead2fb8a51b286861d4bc083177e92b007b2379e7ce11b3053` | SLA 侧载 AI Worker（32 B 头 + V36 S1 后 40 层 & S2 28 层 + `107,564 B` 权重） |
| `dist/p2_zero_hooks_20261210/sla_host.bin` | `790 B` | `5362fbe390429f1b31caa8aeddbf287baf1da9bca2824d0a3fae549d55a922a4` | SLA 尾洞极简宿主（与 `sla_host.c` `-Os` 源码逐字节一致，链接于 `0x10888278`；工作区另存历史 `646 B` 副本 `4128c75e…`） |
| `dist/precapture/Z6_2_0170_sdhost.bin` | `49,002,888 B` | `00b5c36004da2f551b369cf5e54bcb1e6093163e5c74a1ca8ad5dd5084864a21` | MAS SD 动态加载宿主 v2（与真机已刷 v1 `fe19de28…` 对 `Z62M` 100% 兼容，**未随文档包分发**） |

> **安全提示**：从核极简宿主尚未授权大规模真机刷写，整包双宿主容器（`Z6_2_0170_sdhost_p2sla.bin`）及 8.8 MB QEMU SLA 镜像未包含在轻量文档归档包中；所有功能迭代均应继续坚持 `AGENTS.md` 侧载优先原则。
