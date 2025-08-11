"""
LLVM IR Pruner Module

This module performs mark-and-sweep to retain only tainted basic blocks and functions,
emitting a reduced LLVM IR file focused on input processing and validation.
"""

from typing import Dict, List, Set, Optional
from .ir_loader import IRLoader
from .region_identifier import RegionIdentifier  
from .taint_tracker import TaintTracker
from pathlib import Path
import re


class IRPruner:
    """Prunes LLVM IR to retain only input processing and validation code."""
    
    def __init__(self, ir_loader: IRLoader, region_identifier: RegionIdentifier, taint_tracker: TaintTracker):
        """Initialize with analysis components."""
        self.ir_loader = ir_loader
        self.region_identifier = region_identifier
        self.taint_tracker = taint_tracker
        self.retained_functions = set()
        self.retained_blocks = set()
        self.retained_globals = set()
        self.pruning_stats = {}
        
    def prune_ir(self, output_path: str) -> Dict[str, any]:
        """Main method to prune the IR and generate reduced file."""
        # Step 1: Mark components to retain
        self._mark_components_to_retain()
        
        # Step 2: Add necessary dependencies
        self._add_dependencies()
        
        # Step 3: Generate pruned IR
        pruned_ir = self._generate_pruned_ir()
        
        # Step 4: Write to output file
        self._write_pruned_ir(pruned_ir, output_path)
        
        # Step 5: Calculate statistics
        self._calculate_pruning_stats()
        
        return {
            'output_path': output_path,
            'retained_functions': list(self.retained_functions),
            'retained_blocks': list(self.retained_blocks),
            'retained_globals': list(self.retained_globals),
            'pruning_stats': self.pruning_stats
        }
    
    def _mark_components_to_retain(self):
        """Mark functions, basic blocks, and globals to retain."""
        # Retain all tainted functions
        self.retained_functions.update(self.taint_tracker.tainted_functions)
        
        # Retain all tainted basic blocks
        self.retained_blocks.update(self.region_identifier.tainted_blocks)
        
        # Retain functions that contain any tainted blocks
        tainted_funcs_from_blocks = self.region_identifier.get_tainted_functions()
        self.retained_functions.update(tainted_funcs_from_blocks)
        
        print(f"[MARK] Marked {len(self.retained_functions)} functions for retention")
        print(f"[MARK] Marked {len(self.retained_blocks)} basic blocks for retention")
    
    def _add_dependencies(self):
        """Add necessary dependencies for retained components."""
        # Add functions called by retained functions
        call_graph = self.ir_loader.get_call_graph()
        
        changed = True
        iteration = 0
        max_iterations = 20
        
        while changed and iteration < max_iterations:
            changed = False
            iteration += 1
            current_functions = self.retained_functions.copy()
            
            for func_name in current_functions:
                if func_name in call_graph:
                    for called_func in call_graph[func_name]:
                        if called_func not in self.retained_functions:
                            # Check if called function exists in the module
                            if called_func in self.ir_loader.functions:
                                self.retained_functions.add(called_func)
                                changed = True
        
        # Add all basic blocks for retained functions
        for func_name in self.retained_functions:
            if func_name in self.ir_loader.functions:
                func_info = self.ir_loader.functions[func_name]
                for bb_name in func_info.get('basic_blocks', []):
                    bb_key = f"{func_name}::{bb_name}"
                    self.retained_blocks.add(bb_key)
        
        # Add globals referenced by retained functions
        self._add_referenced_globals()
        
        print(f"[DEPENDENCIES] Total retained functions: {len(self.retained_functions)}")
        print(f"[DEPENDENCIES] Total retained blocks: {len(self.retained_blocks)}")
        print(f"[DEPENDENCIES] Total retained globals: {len(self.retained_globals)}")
    
    def _add_referenced_globals(self):
        """Add global variables referenced by retained code."""
        for bb_key in self.retained_blocks:
            bb_info = self.ir_loader.get_basic_block_by_key(bb_key)
            if not bb_info:
                continue
                
            for instr in bb_info['instructions']:
                instr_str = instr['instruction']
                
                # Look for global variable references
                global_refs = re.findall(r'@(\w+)', instr_str)
                for global_name in global_refs:
                    if global_name in self.ir_loader.global_variables:
                        self.retained_globals.add(global_name)
    
    def _generate_pruned_ir(self) -> str:
        """Generate the pruned LLVM IR code."""
        pruned_lines = []
        
        # Read original IR file
        with open(self.ir_loader.ll_file_path, 'r') as f:
            original_content = f.read()
        
        # Check if we need to handle opaque pointers
        needs_conversion = 'ptr' in original_content and '= type {' in original_content
        if needs_conversion:
            print("[PRUNER] Converting opaque pointers in output...")
            # Convert opaque pointers for output compatibility
            original_content = self._convert_opaque_pointers_for_output(original_content)
        
        original_lines = original_content.split('\n')
        
        # Add module header
        pruned_lines.extend(self._get_module_header(original_lines))
        
        # Add retained global variables
        pruned_lines.extend(self._get_retained_globals(original_lines))
        
        # Add retained functions
        pruned_lines.extend(self._get_retained_functions(original_lines))
        
        # Ensure proper line endings and remove empty lines at the end
        pruned_content = []
        for line in pruned_lines:
            if isinstance(line, str):
                # Handle individual strings
                pruned_content.append(line.rstrip())
            else:
                # Should not happen, but handle gracefully
                pruned_content.append(str(line).rstrip())
        
        # Join with newlines and clean up
        result = '\n'.join(pruned_content)
        
        # Remove excessive blank lines but keep structure
        result = re.sub(r'\n\s*\n\s*\n', '\n\n', result)
        
        # Ensure file ends with a single newline
        if not result.endswith('\n'):
            result += '\n'
            
        return result
    
    def _get_module_header(self, original_lines: List[str]) -> List[str]:
        """Extract module header (target info, type definitions, etc.)."""
        header_lines = []
        in_function = False
        
        for line in original_lines:
            line_stripped = line.strip()
            
            # Stop at first function definition
            if line_stripped.startswith('define '):
                break
                
            # Include module metadata, target info, type definitions
            if (line_stripped.startswith(';') or
                line_stripped.startswith('source_filename') or
                line_stripped.startswith('target ') or
                line_stripped.startswith('%struct') or
                line_stripped.startswith('%union') or
                line_stripped == ''):
                header_lines.append(line)
        
        return header_lines
    
    def _get_retained_globals(self, original_lines: List[str]) -> List[str]:
        """Extract retained global variables."""
        global_lines = []
        
        for line in original_lines:
            line_stripped = line.strip()
            
            # Skip to global variable definitions
            if line_stripped.startswith('@'):
                # Extract global variable name
                match = re.match(r'@(\w+)', line_stripped)
                if match:
                    global_name = match.group(1)
                    if global_name in self.retained_globals:
                        global_lines.append(line)
            elif line_stripped.startswith('define '):
                # Stop at function definitions
                break
        
        return global_lines
    
    def _get_retained_functions(self, original_lines: List[str]) -> List[str]:
        """Extract retained functions with their basic blocks."""
        function_lines = []
        current_function = None
        in_function = False
        function_content = []
        
        for line in original_lines:
            line_stripped = line.strip()
            
            # Start of function definition
            if line_stripped.startswith('define '):
                if in_function and current_function in self.retained_functions:
                    function_lines.extend(function_content)
                
                # Extract function name
                match = re.search(r'@(\w+)\(', line_stripped)
                current_function = match.group(1) if match else None
                in_function = True
                function_content = [line]
                
            elif in_function:
                function_content.append(line)
                
                # End of function
                if line_stripped == '}':
                    if current_function in self.retained_functions:
                        # Filter basic blocks within the function
                        filtered_content = self._filter_function_blocks(function_content, current_function)
                        function_lines.extend(filtered_content)
                    
                    in_function = False
                    function_content = []
                    current_function = None
            
            # Function declarations (no body)
            elif line_stripped.startswith('declare '):
                match = re.search(r'@(\w+)\(', line_stripped)
                func_name = match.group(1) if match else None
                if func_name in self.retained_functions:
                    function_lines.append(line)
        
        return function_lines
    
    def _filter_function_blocks(self, function_content: List[str], func_name: str) -> List[str]:
        """Filter basic blocks within a function to retain only tainted ones."""
        # For now, return all content since we need to maintain CFG integrity
        # In a more sophisticated implementation, we could try to remove
        # untainted basic blocks while preserving control flow
        
        # TODO: Implement more granular basic block filtering
        # This would require careful handling of:
        # - Branch targets
        # - Phi node operands
        # - Exception handling
        
        return function_content
    
    def _write_pruned_ir(self, pruned_ir: str, output_path: str):
        """Write the pruned IR to output file."""
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_file, 'w') as f:
            f.write(pruned_ir)
        
        print(f"[PRUNED IR] Written to {output_path}")
    
    def _calculate_pruning_stats(self):
        """Calculate pruning statistics."""
        original_functions = len(self.ir_loader.functions)
        original_blocks = len(self.ir_loader.basic_blocks)
        original_globals = len(self.ir_loader.global_variables)
        
        retained_functions = len(self.retained_functions)
        retained_blocks = len(self.retained_blocks) 
        retained_globals = len(self.retained_globals)
        
        # Calculate file size reduction
        original_size = self.ir_loader.ll_file_path.stat().st_size
        
        self.pruning_stats = {
            'original_functions': original_functions,
            'retained_functions': retained_functions,
            'functions_removed': original_functions - retained_functions,
            'function_reduction_percent': ((original_functions - retained_functions) / original_functions * 100) if original_functions > 0 else 0,
            
            'original_blocks': original_blocks,
            'retained_blocks': retained_blocks,
            'blocks_removed': original_blocks - retained_blocks,
            'block_reduction_percent': ((original_blocks - retained_blocks) / original_blocks * 100) if original_blocks > 0 else 0,
            
            'original_globals': original_globals,
            'retained_globals': retained_globals,
            'globals_removed': original_globals - retained_globals,
            'global_reduction_percent': ((original_globals - retained_globals) / original_globals * 100) if original_globals > 0 else 0,
            
            'original_file_size_bytes': original_size
        }
        
        print(f"[STATS] Functions: {retained_functions}/{original_functions} ({self.pruning_stats['function_reduction_percent']:.1f}% reduction)")
        print(f"[STATS] Basic blocks: {retained_blocks}/{original_blocks} ({self.pruning_stats['block_reduction_percent']:.1f}% reduction)")
        print(f"[STATS] Globals: {retained_globals}/{original_globals} ({self.pruning_stats['global_reduction_percent']:.1f}% reduction)")
    
    def get_removed_functions(self) -> Set[str]:
        """Get the set of functions that were removed."""
        all_functions = set(self.ir_loader.functions.keys())
        return all_functions - self.retained_functions
    
    def get_removed_blocks(self) -> Set[str]:
        """Get the set of basic blocks that were removed."""
        all_blocks = set(self.ir_loader.basic_blocks.keys())
        return all_blocks - self.retained_blocks
    
    def _convert_opaque_pointers_for_output(self, ll_code: str) -> str:
        """Convert opaque pointer types for output compatibility."""
        import re
        
        print("Converting opaque pointers for output compatibility...")
        
        # Step 1: Convert struct definitions - replace ptr with i8*
        ll_code = re.sub(r'\bptr\b', 'i8*', ll_code)
        
        # Step 2: Fix instruction patterns that may be malformed after conversion
        # Fix load instructions
        ll_code = re.sub(r'load\s+i8\*\s*,\s*i8\*\*', 'load i8*, i8**', ll_code)
        
        # Fix store instructions  
        ll_code = re.sub(r'store\s+i8\*\s+([^,]+)\s*,\s*i8\*\*', r'store i8* \1, i8**', ll_code)
        
        # Fix getelementptr instructions
        ll_code = re.sub(r'getelementptr\s+inbounds\s+i8\*\s*,\s*i8\*\*', 'getelementptr inbounds i8*, i8**', ll_code)
        ll_code = re.sub(r'getelementptr\s+i8\*\s*,\s*i8\*\*', 'getelementptr i8*, i8**', ll_code)
        
        # Fix call instructions
        ll_code = re.sub(r'call\s+([^(]+)\s*\(\s*i8\*', r'call \1(i8*', ll_code)
        
        # Fix function signatures
        ll_code = re.sub(r'declare\s+([^(]+)\s*\(\s*i8\*', r'declare \1(i8*', ll_code)
        ll_code = re.sub(r'define\s+([^(]+)\s*\(\s*i8\*', r'define \1(i8*', ll_code)
        
        # Clean up spacing
        ll_code = re.sub(r'\s+', ' ', ll_code)
        ll_code = re.sub(r'\s*,\s*', ', ', ll_code)
        ll_code = re.sub(r' \n', '\n', ll_code)
        
        return ll_code 