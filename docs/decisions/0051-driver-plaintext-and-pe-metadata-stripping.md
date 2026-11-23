# ADR-0051: 驱动二进制明文消除（编译期宽串加密、立即数去明文）与 PE 导出/调试元数据剥离

- **状态**: 已采纳
- **日期**: 2026-11-22
- **涉及工程**: `MainDrv` (`Machenike.vcxproj` / `Utils.h` / `DriverCore.cpp` / `ApiMonitor.cpp`)

---

## 1. 背景与根因

对 `ReleaseLLVM|x64` 产出的 `i225v_llvm.sys` 进行静态字符串与 PE 元数据审计，发现三类残余特征：

1. **OLLVM `--string-obfus` 仅作用于窄串，宽字符串 `L"..."` 全量明文落盘 `.text`**：如 `mockace`、`mock_ace`、`_ace_`、`-ace-`、`ADVT`、`ACE_VT`、`ACE-VT`、`Foreign/ACE`、`sguard`、`tensafe`、`gameoverlay`、`dxhook`。
2. **源码直接写入明文立即数导致栈解密失效**：`DriverCore.cpp` 中的 `0x72446C656E72654BULL ^ maskA` 与 `DRV_WSK_CANARY_MAGIC` 先将明文立即数加载进寄存器再异或，在指令流中留下 `KernelDr` / `vAuthKey` / `DAOL_KSW` 明文。
3. **PE 元数据暴露驱动构建文件名**：链接器配置 `/EXPORT:DriverEntry` 生成 `.edata` 并写入 `i225v_llvm.sys`；默认开启的 Debug Information 在 `.rdata` 写入 `i225v_llvm.pdb`。

---

## 2. 技术决策

1. **编译期宽串混淆宏 `MK_OBF_WSTR` (`Security/Utils.h`)**：
   - 使用 `static constexpr ObfWStrData` 在编译期完成 `USHORT` 异或编码（避免 C++14 退化为运行期构造而在 `.rdata` 残留明文），运行期通过 `volatile USHORT` 密钥在栈上解码返回 `ObfWStrStack`。
   - 替换 `DriverCore::IsAceModuleName` 与 `ApiMonitor.cpp` 中全部敏感反作弊识别宽串及 `Foreign/ACE`。
2. **统一 `BuildKernelAuthKey` 与预异或密文常量 (`Core/DriverCore.cpp`)**：
   - 将 3 处重复的 `dynAuthKey` 构建收敛为单一内联函数 `BuildKernelAuthKey`，源码仅存预异或密文 `0x27EE39CF3BD830E1ULL` / `0xD330E13DDE20EB23ULL`，运行期单次异或还原。
   - 对 `InitHeadlessCanary` 写入的 `DRV_WSK_CANARY_MAGIC` 采用编译期常量折叠密文 + 运行期 `volatile` 掩码还原。
3. **PE 元数据剥离与 `.vm` 节区收敛 (`Machenike.vcxproj`, `Security/Utils.cpp`)**：
   - 驱动入口仅通过 `<EntryPointSymbol>DriverEntry</EntryPointSymbol>` 声明，移除 `/EXPORT:DriverEntry` 彻底消除 `.edata` 节区。
   - 显式设置 `<GenerateDebugInformation>false</GenerateDebugInformation>` 移除 Debug Directory 与 PDB 文件名明文。
   - 在 `ReleaseLLVM|x64` 链接器追加 `/MERGE:.vm=.text` 彻底消除独立的 `.vm` 特征节区；全局编译器追加零 `alloca` 风险的 `-mllvm --sub` 打散未混淆模块指令流；在 [Utils.cpp](file:///E:/Project/Drv/MainDrv/Security/Utils.cpp#L111-L115) 提取 `GetHashMultiplier()` 以 `volatile` 异或遮蔽 `0x1003F` 乘子。
