"""Basic analysis capability domain."""

from ..model import CapabilityDefinition, ModuleDefinition

MODULE = ModuleDefinition(
    id="basic",
    name="基础分析",
    description="建立二进制、ELF/PE、代码结构和统一 IR 的基础事实。",
    capabilities=(
        CapabilityDefinition("basic.file", "file", "文件分析", "文件属性、指纹、Magic 与基础识别。"),
        CapabilityDefinition("basic.pe", "pe", "PE / DLL 解析", "PE/DLL 头、节表、导入导出表、资源、调试路径与安全标志。"),
        CapabilityDefinition("basic.elf", "elf", "ELF 解析", "ELF Header、Section、Segment 等静态结构。"),
        CapabilityDefinition("basic.symbols", "symbols", "Symbol 解析", "导入、导出符号与符号属性。"),
        CapabilityDefinition("basic.dwarf", "dwarf", "DWARF 解析", "调试信息、源码位置、类型和变量信息。"),
        CapabilityDefinition("basic.types", "types", "类型恢复", "函数签名、变量和复合类型恢复。"),
        CapabilityDefinition("basic.cpp", "cpp", "C++ 恢复", "RTTI、vtable、继承和构造析构关系。"),
        CapabilityDefinition("basic.dynamic", "dynamic", "动态链接", "依赖库、搜索路径、构造入口、符号版本与重定位。"),
        CapabilityDefinition("basic.disasm", "disasm", "反汇编", "指令、函数边界和代码区域恢复。"),
        CapabilityDefinition("basic.cfg", "cfg", "CFG 恢复", "基本块、边和控制流结构恢复。"),
        CapabilityDefinition("basic.callgraph", "callgraph", "Call Graph 恢复", "Caller/Callee 与跨函数调用关系。"),
        CapabilityDefinition("basic.dataflow", "dataflow", "Data Flow 分析", "Use-Def、数据依赖和基础传播关系。"),
        CapabilityDefinition("basic.xref", "xref", "交叉引用", "指令操作数到字符串字面量等数据地址的引用还原。"),
        CapabilityDefinition("basic.jni", "jni", "JNI 注册表", "静态 Java_* 导出与 RegisterNatives 动态注册的统一还原。"),
    ),
)

__all__ = ["MODULE"]
