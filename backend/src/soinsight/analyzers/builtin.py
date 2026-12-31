"""Built-in analyzer registration point."""

from ..core.analyzer import AnalyzerRegistry
from .advanced import AdvancedStringsAnalyzer
from .algorithm import AdvancedAlgorithmAnalyzer
from .binary_diff import AutomationBinaryDiffAnalyzer
from .basic import BasicElfAnalyzer, BasicFileAnalyzer
from .pe import BasicPeAnalyzer
from .callgraph import BasicCallgraphAnalyzer
from .cfg import BasicCfgAnalyzer
from .constants import AdvancedConstantsAnalyzer
from .cpp import BasicCppAnalyzer
from .dataflow import BasicDataflowAnalyzer
from .file_format import AdvancedFileFormatAnalyzer
from .fuzz_target import AutomationFuzzTargetAnalyzer
from .harness import AutomationHarnessAnalyzer
from .compiler import AdvancedCompilerAnalyzer
from .obfuscation import AdvancedObfuscationAnalyzer
from .protocol import AdvancedProtocolAnalyzer
from .jni import BasicJniAnalyzer
from .library import AdvancedLibraryAnalyzer
from .dynamic_link import BasicDynamicAnalyzer
from .disasm import BasicDisasmAnalyzer
from .dwarf import BasicDwarfAnalyzer
from .dynamic_trace import DynamicTraceAnalyzer
from .dynamic_loading import SecurityDynamicLoadingAnalyzer
from .security import (
    SecurityDangerousApiAnalyzer,
    SecurityHardeningAnalyzer,
    SecurityRiskAnalyzer,
    SecurityVulnerabilityAnalyzer,
)
from .symbols import BasicSymbolsAnalyzer
from .types import BasicTypesAnalyzer
from .xref import BasicXrefAnalyzer
from .automation_report import AutomationReportAnalyzer
from .automation_seed import AutomationSeedAnalyzer
from .crash_cluster import AutomationCrashClusterAnalyzer
from .workflow import AutomationWorkflowAnalyzer
from .dynamic_arguments import DynamicArgumentsAnalyzer
from .dynamic_coverage import DynamicCoverageAnalyzer
from .dynamic_memory import DynamicMemoryAnalyzer
from .dynamic_syscalls import DynamicSyscallAnalyzer


def register_builtin_analyzers(registry: AnalyzerRegistry) -> None:
    registry.register(BasicFileAnalyzer())
    registry.register(BasicPeAnalyzer())
    registry.register(BasicElfAnalyzer())
    registry.register(BasicSymbolsAnalyzer())
    registry.register(BasicDwarfAnalyzer())
    registry.register(BasicTypesAnalyzer())
    registry.register(BasicCppAnalyzer())
    registry.register(BasicDisasmAnalyzer())
    registry.register(BasicCfgAnalyzer())
    registry.register(BasicCallgraphAnalyzer())
    registry.register(BasicDataflowAnalyzer())
    registry.register(BasicDynamicAnalyzer())
    registry.register(BasicXrefAnalyzer())
    registry.register(AdvancedConstantsAnalyzer())
    registry.register(AdvancedAlgorithmAnalyzer())
    registry.register(AdvancedFileFormatAnalyzer())
    registry.register(AdvancedLibraryAnalyzer())
    registry.register(AdvancedCompilerAnalyzer())
    registry.register(AdvancedProtocolAnalyzer())
    registry.register(AdvancedObfuscationAnalyzer())
    registry.register(DynamicTraceAnalyzer())
    registry.register(AutomationFuzzTargetAnalyzer())
    registry.register(AutomationHarnessAnalyzer())
    registry.register(AutomationBinaryDiffAnalyzer())
    registry.register(BasicJniAnalyzer())
    registry.register(AdvancedStringsAnalyzer())
    registry.register(SecurityHardeningAnalyzer())
    registry.register(SecurityDynamicLoadingAnalyzer())
    registry.register(SecurityDangerousApiAnalyzer())
    registry.register(SecurityRiskAnalyzer())
    registry.register(SecurityVulnerabilityAnalyzer())
    registry.register(AutomationSeedAnalyzer())
    registry.register(AutomationReportAnalyzer())
    registry.register(AutomationCrashClusterAnalyzer())
    registry.register(AutomationWorkflowAnalyzer())
    registry.register(DynamicArgumentsAnalyzer())
    registry.register(DynamicMemoryAnalyzer())
    registry.register(DynamicSyscallAnalyzer())
    registry.register(DynamicCoverageAnalyzer())
