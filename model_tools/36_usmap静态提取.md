# 36 — 从 libUnreal.so 静态提取 UE5 反射表（usmap 自研）

> 目标：不依赖社区 usmap、不运行游戏，纯静态从 Android ELF 里还原 UE5 的类型反射数据，
> 用于 CUE4Parse 解析 `PKG_UnversionedProperties` 包。

## 结论先说

**可行，且已经做到 99.7%**：9790 个类注册、6633 个类带完整属性表、43456 个名字，
生成 1.47 MB usmap。CUE4Parse 能解析到最后一个 struct 前 0.3% 处。

**但有两个硬障碍**：

1. **父类（SuperStruct）静态不可得** —— UE5 把它放在 `GetPrivateStaticClass` 的运行时参数里，
   编译器优化后栈参数不是有效代码指针，无法静态还原。
2. **尾部 0.3% 字节对齐** —— CUE4Parse 的 `FArchive.Read()` 无参重载对 `propCount`/`arrayDim`
   的实际宽度与 usmap 标准规范不一致，需要逐字对照源码。

**最快路径仍是下载社区 usmap**（AyakaMods，免费注册，1.7 MB / UE5.6.1）。

---

## 一、关键结构还原（全部实测）

### 1.1 定位入口：`bl GetPrivateStaticClass`

UE5 每个 UClass 的 `StaticClass()` 函数体固定模式：

```asm
adrp x8, #page
ldr  x0, [x8, #off]        ; 读静态缓存
cbz  x0, .slow             ; 为 0 则构造
...
.slow:
adrp x19, #page
adrp x1,  #page
add  x19, x19, #off        ; &PrivateStaticClass
add  x1,  x1,  #off        ; ← &FClassParams
mov  x0, x19
bl   GetPrivateStaticClass
```

扫 `.text` 全部 39,843,588 条指令，`bl` 目标等于 `0x29b09fc` 的有 **9,917 处**，
回溯 `adrp x1 + add x1` 得到 **9,917 个 FClassParams 地址**。

### 1.2 FClassParams 布局（实测，Android/ELF64）

| 偏移 | 内容 |
|---|---|
| +0x00 | `Z_Construct_UClass_X`（不是 StaticClass 本身） |
| +0x08 | PackageName 短名（ASCII，如 `Engine`） |
| +0x10 | ClassConfigName（通常空串） |
| +0x18/+0x20/+0x30 | FuncInfo 相关三个指针 |
| +0x28 | **PropertyArray**（`FPropertyParamsBase* const*`，nullptr 结尾） |
| +0x38 | ClassFlags / ClassCastFlags packed |
| +0x40 | StaticClass 函数地址 |
| +0x48 | Z_Construct（与 +0x00 重复） |

**没有 ClassName 字段**（UE4.17 之后移除），类名在 `Z_Construct` 的机器码里。

### 1.3 类名提取

`Z_Construct_UClass_USkinnedMeshComponent`（`0x4e146c4`）：

```asm
adrp x0, #0x499000
add  x0, x0, #0x4b4        ; 0x4994b4  UTF-16 "/Script/Engine"
adrp x1, #0x13a000
add  x1, x1, #0x934        ; 0x13a934  UTF-16 "SkinnedMeshComponent"
adrp x3, #0x4e15000
add  x3, x3, #0xc5c        ; VTableHelper 副本
mov  w4, #0x920            ; ClassFlags
mov  w5, #0x10             ; ClassCastFlags
bl   ConstructUClass
```

**类名是 UTF-16，包路径也是 UTF-16。** 这是之前搜 ASCII 只找到 1 处的原因。

### 1.4 属性记录（变长，由 PropertyArray 索引）

| 偏移 | 内容 |
|---|---|
| +0x00 | NameUTF8（ASCII） |
| +0x08 | TypeNameUTF8（几乎全为 0） |
| +0x10 | PropertyFlags (u32) + Offset 打包 |
| +0x18 | **类型编码**（低 6 位 = EPropertyGenFlags，0x40 = TObjectPtr） |
| +0x30 | 属性名 FName（packed: index<<16 | number） |
| +0x38 | 类型构造：`Z_Construct_UClass_X` 或 `Z_Construct_UScriptStruct_X` |

**实测类型值**（低 6 位）：

| 值 | 类型 | 验证样本 |
|---|---|---|
| 3 | Int | ForcedLodModel |
| 10 | Float | StreamingDistanceMultiplier |
| 12 | Bool | bForceWireframe / bOverrideMinLod |
| 14 | WeakObject | LeaderPoseComponent（TWeakObjectPtr） |
| 18 | Object | SkeletalMesh / SkinnedAsset（TObjectPtr，带 0x40） |
| 22 | Array | Materials / MeshDeformerInstances |
| 25 | Struct | ImportedBounds（FBoxSphereBounds） |
| 30 | Enum | SkinCacheUsage / VisibilityBasedAnimTickOption |

### 1.5 Struct 类型名

`+0x38` → `Z_Construct_UScriptStruct_X` → `bl GetPrivateStaticStruct`（`0x29b07a8`），
其 `x1` 指向 `FStructParams`，**`+0x18` 就是结构名**：

```
FStructParams @ 0xbd12e98  → +0x18 = "BoxSphereBounds"
FStructParams @ 0xbd0f438  → +0x18 = "Vector"
FStructParams @ 0xc4160c8  → +0x18 = "SkeletalMaterial"
```

**这是 StructProperty / ArrayProperty 元素类型名的唯一来源。**

---

## 二、提取结果

| 项 | 数量 |
|---|---|
| FClassParams 总数 | 9,917 |
| 去重后类 | 9,790 |
| 带属性的类 | 6,633 |
| 属性总数 | 48,449 |
| 唯一名字 | 43,456 |
| usmap 大小 | 1.47 MB |

**验证样本**：

```
SkinnedMeshComponent   props=45
SkeletalMesh           props=37
SkeletalMesh 属性前 8：
  Skeleton          Object  (USkeleton)
  ImportedBounds    Struct  (FBoxSphereBounds)
  ExtendedBounds    Struct  (FBoxSphereBounds)
  PositiveBoundsExtension  Struct (FVector)
  NegativeBoundsExtension  Struct (FVector)
  Materials         Array<Struct FSkeletalMaterial>
  NaniteSettings    Struct  (FMeshNaniteSettings)
```

**类型与结构名全部正确。**

---

## 三、两个未解决项

### 3.1 SuperStruct（父类）

UE5 的 super 在 `ConstructUClass` 的运行时参数里。`Z_Construct` 的 8 个寄存器 + 6 个栈参数中，
候选地址 `0x4e15d3c`、`0x24e2774`、`0x4778f50` 反汇编后都不是有效函数入口。

**影响**：usmap 里每个 struct 的 `super` 只能写 None。CUE4Parse 解析 unversioned 属性时
沿 super 链遍历，super 缺失会导致属性数量不对、读取错位。

**尝试过的替代**：属性名集合包含推断（UE 子类不重复父类属性，因此不成立，0/6633 命中）。

**可行替代**：属性列表「拍平」——把祖先属性按基类→派生顺序拼进每个类，super 写 None。
但祖先仍未知。

### 3.2 尾部 0.3% 字节对齐

自写 verifier 严格按 usmap 规范解析自己生成的文件：6633 个 struct 全部通过，pos 恰好等于文件长度。

但 CUE4Parse 在 99.7% 处抛 `Read size is bigger than remaining archive length`。

**差异点**：`FArchive.Read()` 无参重载对 `propCount` / `arrayDim` / `index` 的实际宽度。
usmap 标准规范是 `u16/u8/u16`，但 CUE4Parse 的 `Ar.Read()` 可能返回 `int32`。
试过全 u32（98.8%，更差），说明大部分字段确实是 u16，只有个别不同。

**需要**：逐字对照 `CUE4Parse/UE4/Readers/FArchive.cs` 的 `Read()` 重载表。

---

## 四、工具链（可复用）

| 文件 | 作用 |
|---|---|
| `uetool/elfbase.py` | ELF64 节表、VA↔offset、字符串读取 |
| `uetool/scan_static.py` | 扫 `bl GetPrivateStaticClass`，回溯 FClassParams（9,917 个） |
| `uetool/extract_reflect.py` | 反汇编 Z_Construct 提类名/包名，读 PropertyArray 提属性 |
| `uetool/build_usmap_data.py` | 类型映射、影子属性过滤（`_Key`/`_Value`）、Map 键值推断 |
| `uetool/serialize_usmap.py` | usmap v3 二进制序列化 |
| `uetool/verify_usmap.py` | 按规范自解析验证 |
| `uetool/dump_props.py` | 单类属性表 dump（调试用） |

**产物**：

- `D:\ue_work\reflect.json` — 9,790 类完整数据（类名/包名/属性/类型/结构名）
- `D:\ue_work\usmap_structs.json` — 6,633 类属性表
- `D:\ue_work\nte.usmap` — 1.47 MB usmap
- `D:\ue_work\libUnreal.so` — 从 APK 提取的 237 MB ELF

---

## 五、下一步

**A（5 分钟，推荐）**：AyakaMods 注册 → 下载 `NTE Unreal Mappings 1.3`（1.7 MB）→
放到 `uetool/nte.usmap` → 一条命令导出全部 58 个角色模型：

```
uetool\bin\Release\net10.0\uetool.exe "ue/io" "out_model" "uetool/nte.usmap" --all
```

**B（1–2 小时）**：补完 3.2 的字段宽度差异 + 用「属性列表拍平 + 属性名前缀」推断 super。
风险：super 推断可能仍不准，导致属性错位。

**C（不推荐）**：patch CUE4Parse 跳过 tagged properties，直接读 SkeletalMesh 的 native 数据
（LODModels / VertexBuffers）。需要改 C# 源码重编译，且只能拿几何，拿不到材质引用。
