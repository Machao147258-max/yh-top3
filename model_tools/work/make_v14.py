# -*- coding: utf-8 -*-
"""v13 -> v14: MaterialInstanceConstant 补槽 40 (TextureStreamingData 数组) 与槽 43 (纯剥离头结构)"""
import usmaplib

V13 = r"C:\Users\20751\Desktop\绝区0\异环UE5\work\v13.usmap"
V14 = r"C:\Users\20751\Desktop\绝区0\异环UE5\work\v14.usmap"

m = usmaplib.load(V13)
idx = {s[0]: i for i, s in enumerate(m["structs"])}

# 参考: 已有类型的类型码
for n in ("ScalarParameterValue", "Guid"):
    s = m["structs"][idx[n]]
    print(f"{n}: " + ", ".join(f"[{p[0]}]{p[2]}={p[3]}" for p in s[4]))

mi = m["structs"][idx["MaterialInstanceConstant"]]
have = {p[0] for p in mi[4]}
print("\nMI props before:", len(mi[4]), "max idx:", max(have))

# 找 float 的类型码 (ScalarParameterValue.ParameterValue)
spv = m["structs"][idx["ScalarParameterValue"]]
float_code = next(p[3][1] for p in spv[4] if p[2] == "ParameterValue")
byte_code = next(p[3][1] for p in m["structs"][idx["MaterialParameterInfo"]][4] if p[2] == "Association")
name_code = next(p[3][1] for p in m["structs"][idx["MaterialParameterInfo"]][4] if p[2] == "Name")
int_code = next(p[3][1] for p in m["structs"][idx["MaterialParameterInfo"]][4] if p[2] == "Index")
print(f"codes: float={float_code} byte={byte_code} name={name_code} int={int_code}")

# MaterialTextureInfo (NTE 3槽): [0]float [1]float(零) [2]FName
if "MaterialTextureInfo" not in idx:
    m["structs"].append(["MaterialTextureInfo", None, 3, 3, [
        [0, 0, "DataUvScaleMultiplier", ("s", float_code)],
        [1, 0, "Unknown01", ("s", float_code)],
        [2, 0, "TextureName", ("s", name_code)],
    ]])
    idx["MaterialTextureInfo"] = len(m["structs"]) - 1

# slot43: 2 槽全部被 editor-strip skip, 类型占位
if "NTE_StrippedTail" not in idx:
    m["structs"].append(["NTE_StrippedTail", None, 2, 2, [
        [0, 0, "Unknown0", ("s", int_code)],
        [1, 0, "Unknown1", ("s", int_code)],
    ]])
    idx["NTE_StrippedTail"] = len(m["structs"]) - 1

mi[2] = 44  # 属性槽总数
mi[4] = [p for p in mi[4] if p[0] < 35]
mi[4].append([40, 0, "TextureStreamingData", ("arr", ("struct", "MaterialTextureInfo"))])
mi[4].append([43, 0, "NTEUnknownTail", ("struct", "NTE_StrippedTail")])
mi[3] = len(mi[4])  # 实际序列化的属性条数, 必须与写入条数一致

n = usmaplib.save(m, V14)
print(f"saved v14: {n} bytes, MI props={[p[0] for p in mi[4]]}")
