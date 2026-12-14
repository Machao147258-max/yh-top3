# 37 · usmap 格式与父类（super）破解

> 2026-12-09 15:40–16:05
> 结论：**usmap 格式 100% 打通**；**父类静态可提取（推翻此前"不可得"结论）**；剩余卡点是类覆盖率。

## 1. 之前错在哪

上一版 `serialize_usmap.py` 生成的 1.47MB 文件是**自造格式**，CUE4Parse 拿到会崩：

- 头部写成 `magic(u16) + version(u32) + compSize + decompSize`，缺 `compressionMethod` 字节
- 名字长度前缀写成 u32（应为 u8）
- `MapProperty`/`SetProperty`/`EnumProperty` 的类型码用了 UE 内部码（22/23/24），而 usmap 用的是另一套（24/25/26）
- `EnumProperty` 的 extra 写成「跳 1 字节 + u32」，实际是「**先递归 innerType，再读 u32 enumName**」

## 2. 正确格式（从 CUE4Parse 源码逐行确认）

源码：`CUE4Parse/MappingsProvider/Usmap/{UsmapParser,UsmapProperties,FUsmapReader,EPropertyType,EUsmapVersion}.cs`

```
magic              u16  0x30C4
version            u8   EUsmapVersion（0 = Initial）
compressionMethod  u8   EUsmapCompressionMethod（0 = None）
compressedSize     u32
decompressedSize   u32
---- body ----
nameCount          u32
  每个名字:        u8 len + utf8
enumCount          u32
  每个 enum:       u32 name + u8 count + count*(u32 name)
structCount        u32
  每个 struct:     u32 name | u32 super
                   u16 propertyCount | u16 serializablePropertyCount
  每个属性:        u16 index | u8 arrayDim | u32 name | u8 type | [extra]
```

`extra` 规则（`UsmapProperties.ParsePropertyType`）：

| type | 名称 | extra |
|---|---|---|
| 8 | ArrayProperty | innerType（递归） |
| 9 | StructProperty | u32 structName |
| 24 | MapProperty | innerType（递归）+ valueType（递归） |
| 25 | SetProperty | innerType（递归） |
| 26 | EnumProperty | **innerType（递归）+ u32 enumName** |
| 28 | OptionalProperty | innerType（递归） |

`ReadName` = `Read<int>()`（u32 索引，-1 = null）。

### 验证结果

`D:\ue_work\nte3.usmap` — 1,356,758 B / 6,633 类型 / 47,557 属性 / 43,889 名字

CUE4Parse 加载后属性名逐个正确：

```
UserDefinedStruct    props=2  [Status,Guid]
VerseEnum            props=2  [UnderlyingType,VerseEnumFlags]
VerseStruct          props=8  [VerseClassFlags,InitFunction,ModuleClass,Guid,
                               FactoryFunction,OverrideFactoryFunction,UnderlyingType,ConstructorEffects]
SkinnedMeshComponent props=45 super=MeshComponent
SkeletalMesh         props=37 super=SkinnedAsset
Skeleton             props=10 super=Object
```

## 3. 父类（super）—— 之前判断是错的

上一轮结论「FClassParams 里没有 super，静态不可得」**不成立**。super 藏在 `Z_Construct_UClass_X` 的**栈参数**里，不在结构体字段里。

### 调用约定（实测）

`ConstructUClass`（`0x27F45F8`）不是单参数：

```
x0 = PackageName  ("/Script/Engine")
x1 = ClassName    ("SkeletalMesh"，UTF-16)
x2 = UClass**     (StaticClass 变量地址)
x3 = 后置回调函数
w4 = ClassFlags   (0x578)
[sp+0x18] = 父类桩函数
[sp+0x28] = 0x277FB10（固定 ClassWithin 桩）
```

函数体内：

```asm
ldr  x8, [sp, #0x18]
blr  x8              ; x24 = 父类桩()
ldr  x8, [sp, #0x28]
blr  x8              ; x23 = ClassWithin
cmp  x24, x22
csel x1, xzr, x24, eq ; 父类桩返回自己则置 null
ldr  x8, [x8, #0x328]
blr  x8              ; SetSuperStruct(Class, x1)
str  x23, [x22, #0xe0]
```

而 `Z_Construct_UClass_X` 里父类桩是这么塞进去的：

```asm
adrp x10, #... ; add x10, #...   ; x10 = 父类桩地址
adrp x9,  #0x277f000 ; add x9, #0xb10
stp  x10, x9, [sp, #0x20]        ; [sp+0x20] = 父类桩，[sp+0x28] = ClassWithin
bl   #0x27F45F8
```

### 提取算法

1. `z = FClassParams + 0x00`（Z_Construct 地址）
2. 反汇编 `z`，跟踪 `adrp/add`，取 `stp xA, xB, [sp, #0x20]` 的 `xA` → 父类桩
3. 父类桩通常是 `b <父类 Z_Construct>`，跟一层
4. 到达父类 Z_Construct 后，取 `bl ConstructUClass` 前的 `x1` → 父类名

### 结果

`D:\ue_work\super_map.json` — **9,464 / 9,538（99.2%）**

```
SkeletalMesh          -> SkinnedAsset
SkinnedMeshComponent  -> MeshComponent
Skeleton              -> Object
AnimSequence          -> AnimSequenceBase
StaticMesh            -> StreamableRenderAsset
MaterialInterface     -> Object
```

## 4. 剩余卡点：类覆盖率

扫 `.text` 找 `bl ConstructUClass`：**17,491 个调用点**。
但 `bl GetPrivateStaticClass`（`0x29B09FC`）只找到 **9,917** 个 FClassParams。

→ **约 7,500 个类（40%）没被提取**，包括 `SkinnedAsset`、`StreamableRenderAsset`、`MeshComponent`、`Object` 这些模型链必经的父类。

### 为什么致命

UE 的 unversioned 序列化顺序是「**祖先属性先，子类属性后**」。CUE4Parse 沿 usmap 的 super 链合并属性表。父类定义缺失 → 只读子类自己的 37 个属性 → 第一个属性就错位。

实测报错：

```
Could not read MorphTarget named Anomaly_035_morpher correctly
  ParserException: Invalid bool value (1875065202)
```

### 已确认的下一步

`Z_Construct_UClass_SkinnedAsset` = `0x592807C`，它的父类桩 = `0x4511388`（待跟）。
反查 `fcp + 0x00 == Z_Construct` 得到 8 个候选（`0xc161470` 等），但 `+0x28`/`+0x50` 字段布局与已提取的类不一致，还需确定真正的属性数组指针。

更稳的路：**从 17,491 个 site 的 `x1` 拿全类名，再从 StaticClass 变量反查 fcp**。

## 5. 环境状态

| 项 | 值 |
|---|---|
| 包 | `C:\Users\20751\Desktop\异环\ue\io`（global + pakchunk0/1，.utoc/.ucas/.pak） |
| AES | `0xC09B98C5B96110FFE43ECB8D38422FACD7CA967655412EED0E530304690F2F1C` |
| 引擎 | UE 5.6（`0x5060000` / 84279296） |
| usmap | `D:\ue_work\nte3.usmap`（1,356,758 B） |
| super 表 | `D:\ue_work\super_map.json`（9,464 条） |
| FModel | `D:\3d模型读取\FModel.exe` 4.4.4，已配好指向上面两个文件 |
| 挂载结果 | 31,880 文件，`_skin.uasset` 目标 48 个 |

## 6. 产物清单

| 文件 | 说明 |
|---|---|
| `uetool/gen_usmap_final.py` | 标准 usmap 生成器（带自检：字节精确消耗） |
| `uetool/extract_super.py` | 父类批量提取 |
| `D:\ue_work\nte3.usmap` | 当前可用 usmap |
| `D:\ue_work\super_map.json` | 类名 → 父类名 |
| `D:\ue_work\cs\*.cs` | CUE4Parse usmap 源码（格式依据） |
