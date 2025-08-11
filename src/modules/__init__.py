"""
LLVM IR Analysis Modules

Modules for analyzing LLVM IR files to identify input processing regions,
perform taint analysis, and prepare reduced IR for CFG construction.
"""

from .CToLLVMConverter import CToLLVMConverter
from .ir_loader import IRLoader
from .region_identifier import RegionIdentifier
from .taint_tracker import TaintTracker
from .ir_pruner import IRPruner
from .ll_processor import LLVMFileProcessor, process_ll_file

__all__ = [
    'CToLLVMConverter',
    'IRLoader', 
    'RegionIdentifier',
    'TaintTracker',
    'IRPruner',
    'LLVMFileProcessor',
    'process_ll_file'
]
