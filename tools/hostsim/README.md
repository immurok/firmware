# hostsim — ESP32-S3 模拟主机（调连接参数用）

一块 ESP32-S3 冒充电脑：主动扫描并连接**未配对**的 immurok，做 Just Works 配对 + bond，
然后按可配置的策略应对固件发来的连接参数更新请求。被测对象是 CH592F 固件里
`hidkbd.c` / `hiddev.c` 的参数协商逻辑；有了它就不必靠真 macOS / Windows 去碰运气复现
「主机拒绝」「主机不回应」「主机事后覆盖」这些情形。

```
PC 脚本 ──串口：纯文本命令──▶ ESP32-S3 ──BLE central──▶ immurok
        ◀──每行一个 JSON 事件──
```

> **验证状态（2026-12-01）**：策略模块（`hs_policy.c`）和上位机驱动（`hostsim.py`）有单测并通过。
> ESP32 侧代码已在 **ESP-IDF v5.5** 上编译通过并烧进 YD-ESP32-S3：能启动、串口命令有应答、进入扫描、状态灯正常。
> **还没连过真设备**：连接、配对、参数请求的应对都没跑过；L2CAP 响应钩子是对着 v6.1.1 的头文件写的，
> 在 v5.5 上是否拦得到要看第一次 `req` 之后 `status` 里的 `rsp_hook_hits` 涨不涨。`scenarios/` 里的期望值来自固件源码，同样没在真机上跑过。

## 编译烧录

需要 ESP-IDF（API 在 v6.1.1 上核对，实际在 v5.5 上编译；L2CAP 响应钩子依赖该版本 NimBLE 的内部结构，见「实现要点」）。

```bash
cd firmware/tools/hostsim
./flash.sh              # 编译 + 烧录（IDF 取 $IDF_PATH，否则 ~/esp/esp-idf）
./flash.sh -b           # 只编译
./flash.sh -m           # 烧完开监视器
./flash.sh --erase      # 连 NVS 里的 bond 一起擦
```

控制台默认走原生 USB Serial/JTAG（板上标 USB 的口）。只有 USB-UART 桥的板子，按
`sdkconfig.defaults` 里的注释改一行再编译。

### 状态灯

板载 WS2812（`hs_led.c`，RMT 直驱）。默认按 YD-ESP32-S3（丝印 YD-ESP32-23）配：GPIO48，亮度 5%。
换板子或调亮度改 `hs_led.c` 顶部的 `HS_LED_GPIO` / `HS_LED_BRIGHTNESS_PCT`。
这块板的 "RGB" 焊盘默认断开的批次要先短接，否则灯不亮。

| 灯 | 含义 |
|---|---|
| 白 常亮 | 空闲（没在扫描） |
| 蓝 慢闪 | 扫描中 |
| 黄 常亮 | 正在连接 |
| 青 常亮 | 已连接，配对 / 服务发现中 |
| 绿 常亮 | ready |
| 紫 闪一下 | 收到固件的连接参数请求（`req`） |
| 红 闪一下 | 断开 / 配对失败 |

单测（不需要板子、不需要 IDF）：

```bash
cd test
cc -Wall -Wextra -I../main -o test_policy test_policy.c ../main/hs_policy.c && ./test_policy
python3 test_hostsim_py.py
```

## 用法

```bash
./hostsim.py -p /dev/ttyACM0                          # 交互：敲命令，事件实时打印
./hostsim.py -p /dev/ttyACM0 "preset macos27" status  # 发几条就走
./scenarios/phase_check.py two_phase                  # 示例场景：核对两阶段协商
./scenarios/phase_check.py ignore                     # 示例场景：主机不回应时固件何时收手
./scenarios/sleep_leak.py leak                        # 复现「短超时睡眠计数泄漏」（掉电快），配合电流表；另有 control / giveup
```

脚本里：

```python
from hostsim import HostSim
with HostSim("/dev/ttyACM0") as hs:
    hs.cmd("auto off"); hs.cmd("preset reject"); hs.cmd("connect")
    hs.wait("connected", timeout=25)
    req = hs.wait("req", timeout=8)        # 固件来要参数了
    hs.cmd("update 15 0 720")              # 主机主动把参数打回去
    hs.wait("params", timeout=5, to_ms=720)
```

上电默认 `auto on`、策略 `normal`：扫到信号 ≥ -75dBm 的 `immurok IK-1` 就连。
要先配好策略再连，脚本开头先 `auto off`（+ `disconnect`），配完再 `connect`。

## 命令

参数三元组 `<P>` 写作 `<interval_ms>[-<interval_max_ms>] <latency> <timeout_ms>`，
例如 `30-50 0 6000`、`15 22 2000`。interval 取最近的 1.25ms 倍数。不满足规范
`timeout > (1+latency) × interval_max × 2` 的组合直接报 `timeout_rule`（协议栈和控制器都不会下发）。

每条命令恰好以一个 `ok` 或 `err` 事件收尾。

### 连接

| 命令 | 作用 |
|---|---|
| `auto on\|off` | 自动连接扫到的 immurok（断线后也自动重连）。默认 on |
| `scan on\|off` | 只扫描不连，配合 `list` 看周围有谁 |
| `list` | 最近 60s 扫到的设备（每台一个 `dev` 事件） |
| `target <mac>\|any` | 只认某个 MAC（指定后不看名字和信号强度） |
| `rssi <dBm>` | 自动连接的信号门槛，默认 -75 |
| `connect [mac]` | 连一次（15s 内没扫到报 `connect_fail`）。清掉之前的失败冷却 |
| `disconnect` | 断开。`auto on` 时会马上重连，想停住先 `auto off` |
| `unpair` | 清掉本板存的所有 bond（下次连接重新配对） |
| `status` / `policy` / `ping` / `help` / `reboot` | |

### 主机主动改参数

| 命令 | 作用 |
|---|---|
| `update <P>` | 立即发起连接参数更新 |
| `fix <P>` | **固定参数**：模式切成 `reject` 并立即改到 `<P>`，同时把建链初始参数也设成它。之后固件怎么要都不给 |
| `unfix` | 模式切回 `accept` |

### 应对固件请求的策略

| 命令 | 作用 |
|---|---|
| `preset <名字>` | 整套替换成预设，见下表 |
| `mode accept\|reject\|ignore\|liar\|subst` | 见下 |
| `init <P>` | 建链时用的初始参数（下次连接生效） |
| `subst <P>` | `mode subst` 时主机自己要用的参数 |
| `pick range\|min\|max` | `accept` 时把固件给的 interval 区间原样交给控制器 / 取下限 / 取上限 |
| `delay <ms>` | 回应之后隔多久才真正改参数（仅 L2CAP 路径） |
| `clamp itvl_min\|itvl_max <ms>` / `clamp lat_max <n>` / `clamp to_min\|to_max <ms>` / `clamp off` | `accept` 时对固件请求的裁剪（只给一部分） |
| `busy <ms>` | 建链后这段时间内，带 latency 的请求一律拒绝；0 关 |
| `rejectn <n>` | 每条连接的前 n 个请求一律拒绝；0 关 |
| `override <delay_ms> <P> [次数=1]` / `override off` | 应请求改完参数后隔 `delay_ms`，主机再自作主张改成 `<P>`；每条连接最多这么多次 |
| `periodic <秒> <P>` / `periodic off` | 每隔这么久主机主动把参数改成 `<P>` |

模式：

| mode | 回应固件 | 实际参数 |
|---|---|---|
| `accept` | 接受 | 改成固件要的（过 `clamp` / `pick`） |
| `reject` | 拒绝 | 不动 |
| `ignore` | **不回应** | 不动 |
| `liar` | 接受 | 不动 |
| `subst` | 接受 | 改成 `subst` 那组 |

`rejectn`、`busy` 先于 `mode` 判断。

预设（都是整套替换，不残留上一套的设置）：

| 预设 | 内容 |
|---|---|
| `normal` | 初始 30–50ms / 0 / 720ms，有求必应 |
| `macos27` | 初始 15ms / 0 / 720ms；前 3s 拒绝带 latency 的请求；应请求改完 1.7s 后覆盖成 15ms / 22 / 2000ms 一次，之后再要就给。**这是照 `hidkbd.h`「POST-OVERRIDE PARAM RE-REQUEST」一节的实测记录做的近似，不是 macOS 的精确复刻** |
| `reject` / `ignore` / `liar` | 对应模式，其余同 `normal` |
| `capped` | 接受，但 latency 最多给 4（低于固件 `MIN_ACCEPTABLE_SLAVE_LATENCY`=5）、timeout 最多 2000ms |
| `reset` | 有求必应，但每 60s 把参数打回 15ms / 0 / 720ms |

### 和设备对话

| 命令 | 作用 |
|---|---|
| `getparams` | 发 `GET_CONN_PARAMS`(0x03)，设备眼里的当前参数以 `dev_params` 事件返回 |
| `cmd <hex>` | 往 immurok CMD 特征写任意字节，响应以 `ntf` 事件返回。例：`cmd 32`（PAIR_STATUS） |

## 事件

每行 `{"ev":"<名字>","t":<开机至今 ms>, ...}`；`dt` = 建链至今 ms。上位机应忽略非 `{` 开头的行（IDF 自己的日志）。

| ev | 含义 / 主要字段 |
|---|---|
| `hello` | 开机。`fw` |
| `connecting` / `connected` / `connect_fail` | `mac`；`connected` 带当前 `itvl_ms` `lat` `to_ms` |
| `enc` | 加密完成。`bonded` |
| `pair_fail` | 设备拒绝配对（多半当前槽已被别的主机配对）。该地址冷却 30s |
| `ready` | immurok RSP 已订阅，`getparams` / `cmd` 可用 |
| **`req`** | **固件来要参数**。`n` 第几次、`src` (`l2cap`/`ll`)、请求的 `itvl_min_ms` `itvl_max_ms` `lat` `to_ms`；`rsp` 回了什么、`why` (`mode`/`busy`/`rejectn`/`ll_no_such_rsp`)、`apply` 是否改参数及 `apply_*` 目标值 |
| `update` | 主机发起了一次参数更新。`why` (`request`/`override`/`periodic`/`manual`/`fix`)、`rc`（0 = 已交给控制器，非 0 = 没发出去） |
| **`params`** | **参数更新过程结束**，主机侧看到的真实生效值。`status` 非 0 表示更新失败 |
| `dev_params` | 设备自己上报的参数（`src`: `notify` = 0xF0 帧，`get` = 0x03 应答）。和 `params` 对不上就是固件缓存值不同步 |
| `ntf` | RSP 特征的原始通知，`hex` |
| `disconnected` | `reason`（NimBLE 码）、`hci`（HCI 原因码，8 = 监督超时，19 = 对端断开）、`reqs` 本连接收到的请求数 |
| `status` / `policy` / `policy_params` / `dev` / `help` | 对应命令的数据 |
| `warn` | `msg`。`l2cap_rsp_hook_missed` 见下 |
| `ok` / `err` | 命令收尾。`err` 的 `code`：`usage` `bad_param` `timeout_rule` `not_connected` `not_ready` `busy` `unknown_cmd` … |

## 实现要点与局限

- **「未配对」无法从广播里看出来**（mfr data 只有 `qc_done` 位）。做法是连上就配对：已配对的槽处于
  `NO_PAIRING`，配对会失败 → 发 `pair_fail`、断开、该地址冷却 30s。
- **只做 BLE 层 bond，不做 App 层 ECDH 配对**（`PAIR_INIT`/`PAIR_CONFIRM`），所以设备的槽始终是「未配对」，
  可以反复连。bond 存在 ESP32 的 NVS 里，重连走 LTK 直接加密（模拟已配对主机重连）；设备那头 bond 没了
  （出厂重置）会自动删掉本机这份重配一次。
- **L2CAP 响应钩子**：NimBLE 对 L2CAP 参数更新请求只让应用选接受/拒绝，并在接受时立刻用对端参数发起更新。
  `ignore` / `liar` / `subst` / `delay` 都需要把「回什么」和「改不改」拆开，所以回调一律返回拒绝，
  再用链接器 `--wrap=ble_l2cap_sig_tx` 拦下那个响应包改写或丢弃（`hs_ble.c` 的 `__wrap_ble_l2cap_sig_tx`）。
  换 IDF 版本后如果发包路径变了，钩子拦不到，下一次请求时会发 `warn l2cap_rsp_hook_missed`，
  `status` 里的 `rsp_hook_hits` 也不会涨 —— 此时这几种模式不可信。
- **LL 路径**（固件走 LL Connection Parameters Request 而不是 L2CAP 时，`req.src` 为 `ll`）：协议上没有
  「不回应」和「接受但不改」，`ignore` / `liar` 退化为拒绝（`why` 标 `ll_no_such_rsp`），`delay` 不生效。
  CH592 的 `GAPRole_PeripheralConnParamUpdateReq` 预期走 L2CAP，实际走哪条以 `req.src` 为准。
- `accept` + `pick range` 时最终 interval 由 ESP32 控制器在区间里挑，挑哪个值没有保证；要确定性就用 `pick min|max`。
- 一次只连一台设备。
