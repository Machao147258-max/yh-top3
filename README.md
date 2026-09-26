# 某环逆向 TOP3 — 反作弊 / 反调试（附：协议 / SSL / 登录 / 资源）

> 内容 = **对抗 + 补全**：反作弊矩阵、ACE/易盾细节、ACE 协议，以及 **SSL / 登录链 / 资源内容**。
> 含文章 + 脚本 + 反作弊库(.so) + unidbg 探针 + 依赖。不含资源包。

## 目录
```
某环逆向top3\
├─ 文章发布.md        ← 文章（含线路图，9 节）
├─ README.md          ← 本文件
├─ requirements.txt   ← Python 依赖
├─ so\                ← 反作弊/反调试相关库（9 个）
├─ scripts\           ← 对抗 + SSL/登录/资源脚本（116 个）
└─ unidbg\            ← unidbg 探针（.java + run.cmd）
```

## 一、so/ — 反作弊矩阵（9 个）
| SO | 厂商 | 定位 |
| --- | --- | --- |
| **libtprt.so** | 腾讯 **ACE** | 移动反作弊（主战场）|
| libturingmfa.so | 腾讯天御 | MFA |
| libDfga_Catch.so | 完美 **DFGA** | 反外挂 |
| libsecsdk.so | 网易 **易盾** | **DEX-VMP** |
| libthemis.so (+nosvc+patched) | 腾讯 | 加密；含 8 条内联 svc |
| libclient.so | Google | Crashpad |
| libmxcore.so | 完美 | IM（含检测串）|

## 二、文章结构（叙述体）
| 节 | 内容 |
| --- | --- |
| 一 | 反作弊不止一家（矩阵 6 库）|
| 二 | **腾讯 ACE**：破平坦化 / 取串(101 串) / 检测点表 / 自退 0x2603c / 协议魔数 0x87920101 / 绕 libc |
| 三 | **网易易盾 DEX-VMP**：rL 桥 / 解释器 256 opcode 表 / SepData / ClassLoader 链 / 串公式 `((K-c)^K)` |
| 四 | 其余的（**libthemis 8 条 svc** / 天御 / DFGA / Crashpad）|
| 五 | **怎么堵：分层判据** + 堵漏斗 |
| 六 | **Frida 保稳**（Java / libc / raw svc 三层 + patch svc）|
| 七 | 顺带补：**SSL / 无 pinning** |
| 八 | 顺带补：**登录 / 支付 / SDK 链** |
| 九 | 顺带补：**资源内容** |
| 附 | **精确溯源（文件·偏移·函数）** 表 |

## 三、scripts/ 分类（116 个）
| 类 | 代表 |
| --- | --- |
| ACE(libtprt) | `tprt_*.py` `ida_libtprt.py` |
| 易盾(secsdk) | `secsdk_*.py` `search_sepdata*.py` `dump_opcode_table.py` |
| themis/天御/dfga | `themis_*.py` `trace_themis.py` `patch_themis.py` `carve_themis_dex.py` |
| 反调试扫描 | `antidbg_sigs.py` `find_antidbg_xrefs.py` `verify_antidebug.py` `prctl_scan.py` |
| svc/raw syscall | `find_svc.py` `patch_svc.py` `qiling_svc_hook.py` |
| VMP/SepData | `vmp_state.py` `find_vmp_dex.py` `scan_dex_netease.py` |
| **SSL** | `find_ssl_*.py` `scan_all_ssl.py` `find_realpins.py` `verify_pin.py` `frida_ssl_hook.js` |
| **登录/SDK** | `find_login_classes.py` `dex_map.py` `dump_sdk_inventory.py` `native_surface.py` |
| **资源** | `utoc_*.py` `retoc_*.py` `count_assets.py` `extract_obb.py` |
| Frida(.js) | `frida_stable.js` `frida_svc_patch.js` `frida_themis_svc.js` `frida_secsdk*.js` |

## 四、unidbg/ — 探针
`TprtProbe.java` / `SecsdkProbe.java` / `MyJni.java`（修 4 处）/ `JavasupportProbe.java` / `CombinedProbe.java` / `Demo.java` / `run.cmd`

## 五、依赖
见 `requirements.txt`；非 pip：**IDA 9.4**(idat) / **unidbg**(JDK+Maven) / **Frida**(+node) / **Qiling rootfs**。
