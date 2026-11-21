#ifdef SINGLE_MODE
#include "SingleMain.h"
#else
#include "DriverCore.h"
#endif

/*
 * DriverEntry — 驱动标准主入口点
 * 遵循纯静态类架构：所有初始化、模块探测与派遣逻辑统一交由对应模式核心接管
 */
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT pDriverObj, PUNICODE_STRING pRegistryPath)
{
#ifdef SINGLE_MODE
    return SingleMain::Initialize(pDriverObj, pRegistryPath);
#else
    return DriverCore::Initialize(pDriverObj, pRegistryPath);
#endif
}
