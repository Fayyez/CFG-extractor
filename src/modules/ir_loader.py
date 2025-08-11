"""
LLVM IR Loader Module

This module provides functionality to load and parse LLVM IR (.ll) files
using llvmlite, extracting relevant information for input processing analysis.
"""

import llvmlite.ir as ir
import llvmlite.binding as llvm
from typing import Dict, List, Set, Optional, Tuple
from pathlib import Path
import re


class IRLoader:
    """Loads and parses LLVM IR files for analysis."""
    
    def __init__(self, ll_file_path: str):
        """Initialize the IR loader with a .ll file path."""
        self.ll_file_path = Path(ll_file_path)
        self.module = None
        self.functions = {}
        self.global_variables = {}
        self.function_calls = {}
        self.basic_blocks = {}
        
        # Initialize LLVM
        llvm.initialize()
        llvm.initialize_native_target()
        llvm.initialize_native_asmprinter()
    
    def _convert_opaque_pointers(self, ll_code: str) -> str:
        """Convert opaque pointer types (ptr) to typed pointers (i8*) for compatibility."""
        import re
        
        print("Converting opaque pointers to typed pointers...")
        
        # Much simpler approach - only replace 'ptr' with 'i8*' and avoid aggressive cleanup
        # This should preserve the function definitions and other critical parts
        ll_code = re.sub(r'\bptr\b', 'i8*', ll_code)
        
        return ll_code
    
    def load_ir(self) -> bool:
        """Load and parse the LLVM IR file."""
        try:
            with open(self.ll_file_path, 'r') as f:
                ll_code = f.read()
            
            # Check if the IR uses opaque pointers (ptr type)
            if 'ptr' in ll_code and '= type {' in ll_code:
                print("Detected opaque pointers, converting to typed pointers...")
                try:
                    converted_code = self._convert_opaque_pointers(ll_code)
                    print(f"Conversion completed, code length: {len(converted_code)}")
                    self.module = llvm.parse_assembly(converted_code)
                    print("Successfully parsed converted LLVM IR")
                    
                    # Check if module has functions
                    func_count = len(list(self.module.functions))
                    print(f"Module contains {func_count} functions")
                    
                except Exception as convert_error:
                    print(f"Warning: Conversion failed: {convert_error}")
                    # Try original code as fallback
                    try:
                        self.module = llvm.parse_assembly(ll_code)
                        print("Fallback to original code successful")
                    except Exception as fallback_error:
                        print(f"Both conversion and fallback failed: {fallback_error}")
                        raise fallback_error
            else:
                # Standard parsing for older IR format
                print("No opaque pointers detected, using standard parsing")
                self.module = llvm.parse_assembly(ll_code)
            
            self._extract_functions()
            self._extract_global_variables()
            self._analyze_function_calls()
            self._extract_basic_blocks()
            
            return True
            
        except Exception as e:
            print(f"Error loading IR file {self.ll_file_path}: {e}")
            print("Falling back to text-based analysis...")
            return self._fallback_text_analysis()
    
    def _fallback_text_analysis(self) -> bool:
        """Fallback method using text-based parsing when LLVM parsing fails."""
        try:
            with open(self.ll_file_path, 'r') as f:
                ll_code = f.read()
            
            print("Using text-based analysis as fallback...")
            
            # Extract function information using regex
            self._extract_functions_text(ll_code)
            self._extract_globals_text(ll_code)
            self._analyze_calls_text(ll_code)
            self._extract_blocks_text(ll_code)
            
            # Set module to None since we're using text-based analysis
            self.module = None
            
            print(f"[TEXT ANALYSIS] Found {len(self.functions)} functions")
            print(f"[TEXT ANALYSIS] Found {len(self.global_variables)} globals")
            
            return True
            
        except Exception as e:
            print(f"Fallback analysis also failed: {e}")
            return False
    
    def _extract_functions(self):
        """Extract all functions from the module."""
        if self.module is None:
            print("Warning: Module is None, skipping function extraction")
            return
            
        function_count = 0
        for func in self.module.functions:
            function_count += 1
            self.functions[func.name] = {
                'function': func,
                'name': func.name,
                'type': str(func.type),
                'is_declaration': func.is_declaration,
                'arguments': [str(arg.type) for arg in func.args] if not func.is_declaration else [],
                'basic_blocks': []
            }
            
            if not func.is_declaration:
                for bb in func.blocks:
                    self.functions[func.name]['basic_blocks'].append(bb.name)
        
        print(f"Extracted {function_count} functions from LLVM module")
    
    def _extract_global_variables(self):
        """Extract global variables from the module."""
        for gv in self.module.global_variables:
            self.global_variables[gv.name] = {
                'name': gv.name,
                'type': str(gv.type),
                'linkage': str(gv.linkage),
                'is_constant': gv.is_global_constant
            }
    
    def _analyze_function_calls(self):
        """Analyze function calls within each function."""
        for func_name, func_info in self.functions.items():
            if func_info['is_declaration']:
                continue
                
            func = func_info['function']
            calls = []
            
            for bb in func.blocks:
                for instr in bb.instructions:
                    if str(instr).strip().startswith('call'):
                        # Extract called function name
                        call_match = re.search(r'call.*@(\w+)', str(instr))
                        if call_match:
                            called_func = call_match.group(1)
                            calls.append({
                                'called_function': called_func,
                                'instruction': str(instr),
                                'basic_block': bb.name
                            })
            
            self.function_calls[func_name] = calls
    
    def _extract_basic_blocks(self):
        """Extract basic blocks and their instructions."""
        for func_name, func_info in self.functions.items():
            if func_info['is_declaration']:
                continue
                
            func = func_info['function']
            
            for bb in func.blocks:
                bb_info = {
                    'name': bb.name,
                    'function': func_name,
                    'instructions': [],
                    'predecessors': [],
                    'successors': []
                }
                
                for instr in bb.instructions:
                    bb_info['instructions'].append({
                        'opcode': instr.opcode,
                        'instruction': str(instr),
                        'operands': [str(op) for op in instr.operands] if hasattr(instr, 'operands') else []
                    })
                
                self.basic_blocks[f"{func_name}::{bb.name}"] = bb_info
    
    def get_input_api_calls(self) -> Dict[str, List[Dict]]:
        """Identify function calls related to input processing."""
        input_apis = {
            'file_io': ['fread', 'fgets', 'fgetc', 'fscanf', 'getc', 'getchar'],
            'network_io': ['recv', 'recvfrom', 'read', 'readv'],
            'string_input': ['scanf', 'sscanf', 'gets', 'getline'],
            'memory_input': ['memcpy', 'memmove', 'strncpy', 'strcpy'],
            'parsing': ['strtol', 'strtod', 'atoi', 'atof', 'strstr', 'strchr']
        }
        
        identified_calls = {}
        
        for func_name, calls in self.function_calls.items():
            for call in calls:
                called_func = call['called_function']
                for category, apis in input_apis.items():
                    if called_func in apis:
                        if category not in identified_calls:
                            identified_calls[category] = []
                        identified_calls[category].append({
                            'calling_function': func_name,
                            'called_function': called_func,
                            'basic_block': call['basic_block'],
                            'instruction': call['instruction']
                        })
        
        return identified_calls
    
    def get_validation_patterns(self) -> List[Dict]:
        """Identify validation patterns in the IR."""
        validation_patterns = []
        
        for bb_key, bb_info in self.basic_blocks.items():
            for instr in bb_info['instructions']:
                instr_str = instr['instruction']
                
                # Look for comparison operations (validation checks)
                if any(op in instr['opcode'] for op in ['icmp', 'fcmp']):
                    validation_patterns.append({
                        'type': 'comparison',
                        'basic_block': bb_key,
                        'instruction': instr_str,
                        'opcode': instr['opcode']
                    })
                
                # Look for bounds checking patterns
                if 'getelementptr' in instr_str and any(word in instr_str.lower() for word in ['bound', 'size', 'len']):
                    validation_patterns.append({
                        'type': 'bounds_check',
                        'basic_block': bb_key,
                        'instruction': instr_str,
                        'opcode': instr['opcode']
                    })
        
        return validation_patterns
    
    def get_function_by_name(self, name: str) -> Optional[Dict]:
        """Get function information by name."""
        return self.functions.get(name)
    
    def get_basic_block_by_key(self, key: str) -> Optional[Dict]:
        """Get basic block information by key (function::bb_name)."""
        return self.basic_blocks.get(key)
    
    def get_functions_calling(self, target_function: str) -> List[str]:
        """Get list of functions that call the target function."""
        callers = []
        for func_name, calls in self.function_calls.items():
            for call in calls:
                if call['called_function'] == target_function:
                    callers.append(func_name)
                    break
        return callers
    
    def get_call_graph(self) -> Dict[str, List[str]]:
        """Build a call graph of the module."""
        call_graph = {}
        for func_name, calls in self.function_calls.items():
            call_graph[func_name] = [call['called_function'] for call in calls]
        return call_graph
    
    def _extract_functions_text(self, ll_code: str):
        """Extract functions using text-based parsing."""
        import re
        
        # Find function definitions
        func_pattern = r'define\s+(?:dso_local\s+)?(?:\w+\s+)?(?:@)?(\w+)\s*\([^)]*\)'
        declarations_pattern = r'declare\s+(?:\w+\s+)?(?:@)?(\w+)\s*\([^)]*\)'
        
        # Extract function definitions (with bodies)
        for match in re.finditer(func_pattern, ll_code):
            func_name = match.group(1)
            self.functions[func_name] = {
                'name': func_name,
                'type': 'function',
                'is_declaration': False,
                'arguments': [],
                'basic_blocks': []
            }
        
        # Extract function declarations (without bodies)
        for match in re.finditer(declarations_pattern, ll_code):
            func_name = match.group(1)
            if func_name not in self.functions:  # Don't overwrite definitions
                self.functions[func_name] = {
                    'name': func_name,
                    'type': 'declaration',
                    'is_declaration': True,
                    'arguments': [],
                    'basic_blocks': []
                }
    
    def _extract_globals_text(self, ll_code: str):
        """Extract global variables using text-based parsing."""
        import re
        
        # Find global variable definitions
        global_pattern = r'@(\w+)\s*=\s*(?:internal\s+|private\s+|external\s+)?(?:global|constant)'
        
        for match in re.finditer(global_pattern, ll_code):
            global_name = match.group(1)
            self.global_variables[global_name] = {
                'name': global_name,
                'type': 'global',
                'linkage': 'external',
                'is_constant': 'constant' in match.group(0)
            }
    
    def _analyze_calls_text(self, ll_code: str):
        """Analyze function calls using text-based parsing."""
        import re
        
        # Find function calls within each function
        lines = ll_code.split('\n')
        current_function = None
        current_block = None
        
        for line in lines:
            line = line.strip()
            
            # Track current function
            func_match = re.match(r'define\s+(?:dso_local\s+)?(?:\w+\s+)?(?:@)?(\w+)\s*\(', line)
            if func_match:
                current_function = func_match.group(1)
                self.function_calls[current_function] = []
                continue
            
            # Track current basic block
            if ':' in line and not line.startswith(';') and current_function:
                current_block = line.split(':')[0].strip()
                continue
            
            # Find function calls
            if 'call' in line and current_function:
                call_match = re.search(r'call.*@(\w+)\s*\(', line)
                if call_match:
                    called_func = call_match.group(1)
                    self.function_calls[current_function].append({
                        'called_function': called_func,
                        'instruction': line,
                        'basic_block': current_block or 'entry'
                    })
    
    def _extract_blocks_text(self, ll_code: str):
        """Extract basic blocks using text-based parsing."""
        import re
        
        lines = ll_code.split('\n')
        current_function = None
        current_block = None
        block_instructions = []
        
        for line in lines:
            line_stripped = line.strip()
            
            # Track current function
            func_match = re.match(r'define\s+(?:dso_local\s+)?(?:\w+\s+)?(?:@)?(\w+)\s*\(', line_stripped)
            if func_match:
                current_function = func_match.group(1)
                current_block = None
                block_instructions = []
                continue
            
            # End of function
            if line_stripped == '}' and current_function:
                # Save last block if exists
                if current_block and block_instructions:
                    bb_key = f"{current_function}::{current_block}"
                    self.basic_blocks[bb_key] = {
                        'name': current_block,
                        'function': current_function,
                        'instructions': [{'instruction': instr, 'opcode': 'unknown'} 
                                       for instr in block_instructions],
                        'predecessors': [],
                        'successors': []
                    }
                current_function = None
                current_block = None
                block_instructions = []
                continue
            
            # Basic block label
            if ':' in line_stripped and not line_stripped.startswith(';') and current_function:
                # Save previous block
                if current_block and block_instructions:
                    bb_key = f"{current_function}::{current_block}"
                    self.basic_blocks[bb_key] = {
                        'name': current_block,
                        'function': current_function,
                        'instructions': [{'instruction': instr, 'opcode': self._extract_opcode(instr)} 
                                       for instr in block_instructions],
                        'predecessors': [],
                        'successors': []
                    }
                
                # Start new block
                current_block = line_stripped.split(':')[0].strip()
                block_instructions = []
                continue
            
            # Collect instructions in current block
            if current_function and line_stripped and not line_stripped.startswith(';'):
                if current_block is None:
                    current_block = 'entry'  # Default block name
                block_instructions.append(line_stripped)
    
    def _extract_opcode(self, instruction: str) -> str:
        """Extract opcode from instruction string."""
        parts = instruction.split()
        if len(parts) > 0:
            # Handle assignment instructions
            if '=' in instruction:
                eq_index = next(i for i, part in enumerate(parts) if '=' in part)
                if eq_index + 1 < len(parts):
                    return parts[eq_index + 1]
            else:
                return parts[0]
        return 'unknown' 