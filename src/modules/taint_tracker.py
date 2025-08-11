"""
Recursive Taint Tracker Module

This module performs recursive taint tracking to propagate taint information
across SSA operations and inter-procedural calls.
"""

from typing import Dict, List, Set, Tuple, Optional
from .ir_loader import IRLoader
from .region_identifier import RegionIdentifier
import re


class TaintTracker:
    """Performs recursive taint tracking analysis."""
    
    def __init__(self, ir_loader: IRLoader, region_identifier: RegionIdentifier):
        """Initialize with IRLoader and RegionIdentifier instances."""
        self.ir_loader = ir_loader
        self.region_identifier = region_identifier
        self.taint_map = {}  # variable -> taint_info
        self.tainted_functions = set()
        self.tainted_variables = set()
        self.taint_sources = set()
        self.call_graph = {}
        
    def perform_taint_analysis(self) -> Dict[str, any]:
        """Main method to perform recursive taint analysis."""
        # Step 1: Initialize taint sources from input regions
        self._initialize_taint_sources()
        
        # Step 2: Build call graph for inter-procedural analysis
        self.call_graph = self.ir_loader.get_call_graph()
        
        # Step 3: Perform forward taint propagation
        self._forward_taint_propagation()
        
        # Step 4: Perform inter-procedural taint propagation
        self._inter_procedural_propagation()
        
        return {
            'tainted_variables': list(self.tainted_variables),
            'tainted_functions': list(self.tainted_functions),
            'taint_sources': list(self.taint_sources),
            'taint_flows': self._get_taint_flows()
        }
    
    def _initialize_taint_sources(self):
        """Initialize taint sources from input processing regions."""
        input_apis = self.ir_loader.get_input_api_calls()
        
        for category, calls in input_apis.items():
            for call in calls:
                bb_key = f"{call['calling_function']}::{call['basic_block']}"
                
                # Find the instruction and extract tainted variables
                bb_info = self.ir_loader.get_basic_block_by_key(bb_key)
                if bb_info:
                    for instr in bb_info['instructions']:
                        if call['called_function'] in instr['instruction']:
                            tainted_vars = self._extract_tainted_variables_from_call(instr['instruction'])
                            for var in tainted_vars:
                                self.taint_sources.add(var)
                                self._add_taint(var, {
                                    'source': call['called_function'],
                                    'category': category,
                                    'basic_block': bb_key,
                                    'instruction': instr['instruction']
                                })
    
    def _extract_tainted_variables_from_call(self, call_instruction: str) -> Set[str]:
        """Extract variables that become tainted from an input API call."""
        tainted_vars = set()
        
        # Look for assignment in call instruction
        if '=' in call_instruction:
            # Extract left-hand side variable
            match = re.match(r'\s*(%\w+)\s*=', call_instruction)
            if match:
                tainted_vars.add(match.group(1))
        
        # For calls like fread(buffer, size, count, file), buffer becomes tainted
        # Extract buffer arguments based on common patterns
        if any(api in call_instruction for api in ['fread', 'recv', 'read', 'gets']):
            # Extract first argument (typically the buffer)
            args_match = re.search(r'call.*\((.*?)\)', call_instruction)
            if args_match:
                args = args_match.group(1).split(',')
                if args:
                    first_arg = args[0].strip()
                    if first_arg.startswith('%'):
                        tainted_vars.add(first_arg)
        
        return tainted_vars
    
    def _add_taint(self, variable: str, taint_info: Dict):
        """Add taint information for a variable."""
        self.taint_map[variable] = taint_info
        self.tainted_variables.add(variable)
        
        # Mark function as tainted
        if 'basic_block' in taint_info:
            func_name = taint_info['basic_block'].split('::')[0]
            self.tainted_functions.add(func_name)
    
    def _forward_taint_propagation(self):
        """Propagate taint forward through SSA operations."""
        changed = True
        iteration = 0
        max_iterations = 100  # Prevent infinite loops
        
        while changed and iteration < max_iterations:
            changed = False
            iteration += 1
            
            for bb_key, bb_info in self.ir_loader.basic_blocks.items():
                for instr in bb_info['instructions']:
                    if self._propagate_taint_through_instruction(instr, bb_key):
                        changed = True
            
            print(f"[TAINT PROPAGATION] Iteration {iteration}, tainted variables: {len(self.tainted_variables)}")
    
    def _propagate_taint_through_instruction(self, instr: Dict, bb_key: str) -> bool:
        """Propagate taint through a single instruction."""
        instr_str = instr['instruction']
        changed = False
        
        # Skip if instruction doesn't define a new variable
        if '=' not in instr_str or not instr_str.strip().startswith('%'):
            return False
        
        # Extract defined variable
        def_match = re.match(r'\s*(%\w+)\s*=', instr_str)
        if not def_match:
            return False
        
        defined_var = def_match.group(1)
        
        # Skip if already tainted
        if defined_var in self.tainted_variables:
            return False
        
        # Check if any operand is tainted
        operands = instr.get('operands', [])
        used_vars = re.findall(r'(%\w+)', instr_str)
        
        tainted_operands = []
        for var in used_vars:
            if var in self.tainted_variables:
                tainted_operands.append(var)
        
        # If any operand is tainted, propagate taint
        if tainted_operands:
            # Determine propagation rule based on operation
            if self._should_propagate_taint(instr['opcode'], instr_str):
                self._add_taint(defined_var, {
                    'source': 'propagated',
                    'from_variables': tainted_operands,
                    'basic_block': bb_key,
                    'instruction': instr_str,
                    'opcode': instr['opcode']
                })
                changed = True
        
        return changed
    
    def _should_propagate_taint(self, opcode: str, instruction: str) -> bool:
        """Determine if taint should propagate through this operation."""
        # Always propagate through data movement operations
        data_ops = ['load', 'store', 'getelementptr', 'bitcast', 'ptrtoint', 'inttoptr']
        if any(op in opcode for op in data_ops):
            return True
        
        # Propagate through arithmetic operations
        arith_ops = ['add', 'sub', 'mul', 'div', 'rem', 'shl', 'shr']
        if any(op in opcode for op in arith_ops):
            return True
        
        # Propagate through logical operations
        logic_ops = ['and', 'or', 'xor']
        if any(op in opcode for op in logic_ops):
            return True
        
        # Be conservative with comparison operations
        if 'icmp' in opcode or 'fcmp' in opcode:
            return True
        
        # Propagate through phi nodes
        if 'phi' in opcode:
            return True
        
        # Propagate through select operations
        if 'select' in opcode:
            return True
        
        return False
    
    def _inter_procedural_propagation(self):
        """Perform inter-procedural taint propagation."""
        changed = True
        iteration = 0
        max_iterations = 50
        
        while changed and iteration < max_iterations:
            changed = False
            iteration += 1
            
            for func_name, calls in self.ir_loader.function_calls.items():
                for call in calls:
                    if self._propagate_taint_through_call(func_name, call):
                        changed = True
            
            print(f"[INTER-PROC TAINT] Iteration {iteration}, tainted functions: {len(self.tainted_functions)}")
    
    def _propagate_taint_through_call(self, caller_func: str, call_info: Dict) -> bool:
        """Propagate taint through function calls."""
        changed = False
        called_func = call_info['called_function']
        call_instr = call_info['instruction']
        
        # Check if caller has tainted variables at call site
        caller_tainted = caller_func in self.tainted_functions
        
        # Extract call arguments and return value
        call_args = self._extract_call_arguments(call_instr)
        return_var = self._extract_return_variable(call_instr)
        
        # If any argument is tainted, mark called function as tainted
        tainted_args = [arg for arg in call_args if arg in self.tainted_variables]
        
        if tainted_args and called_func not in self.tainted_functions:
            self.tainted_functions.add(called_func)
            changed = True
            
            # Mark return value as tainted if function is tainted
            if return_var:
                self._add_taint(return_var, {
                    'source': 'function_call',
                    'called_function': called_func,
                    'tainted_args': tainted_args,
                    'instruction': call_instr
                })
                changed = True
        
        # If called function is tainted, return value becomes tainted
        elif called_func in self.tainted_functions and return_var and return_var not in self.tainted_variables:
            self._add_taint(return_var, {
                'source': 'tainted_function_return',
                'called_function': called_func,
                'instruction': call_instr
            })
            changed = True
        
        return changed
    
    def _extract_call_arguments(self, call_instruction: str) -> List[str]:
        """Extract argument variables from a call instruction."""
        args = []
        
        # Find arguments in parentheses
        args_match = re.search(r'call.*\((.*?)\)', call_instruction)
        if args_match:
            arg_str = args_match.group(1)
            # Split by comma and extract variables
            for arg in arg_str.split(','):
                arg = arg.strip()
                # Look for SSA variables
                var_match = re.search(r'(%\w+)', arg)
                if var_match:
                    args.append(var_match.group(1))
        
        return args
    
    def _extract_return_variable(self, call_instruction: str) -> Optional[str]:
        """Extract return variable from a call instruction."""
        if '=' in call_instruction:
            match = re.match(r'\s*(%\w+)\s*=', call_instruction)
            if match:
                return match.group(1)
        return None
    
    def _get_taint_flows(self) -> List[Dict]:
        """Get taint flow information."""
        flows = []
        
        for var, taint_info in self.taint_map.items():
            flow = {
                'variable': var,
                'taint_info': taint_info
            }
            
            # Add propagation chain if available
            if 'from_variables' in taint_info:
                flow['propagation_chain'] = self._build_propagation_chain(var)
            
            flows.append(flow)
        
        return flows
    
    def _build_propagation_chain(self, variable: str, visited: Set[str] = None) -> List[str]:
        """Build the propagation chain for a tainted variable."""
        if visited is None:
            visited = set()
        
        if variable in visited:
            return [variable]  # Cycle detected
        
        visited.add(variable)
        chain = [variable]
        
        if variable in self.taint_map:
            taint_info = self.taint_map[variable]
            if 'from_variables' in taint_info:
                for from_var in taint_info['from_variables']:
                    sub_chain = self._build_propagation_chain(from_var, visited.copy())
                    chain.extend(sub_chain)
        
        return chain
    
    def is_variable_tainted(self, variable: str) -> bool:
        """Check if a variable is tainted."""
        return variable in self.tainted_variables
    
    def is_function_tainted(self, function: str) -> bool:
        """Check if a function is tainted."""
        return function in self.tainted_functions
    
    def get_taint_summary(self) -> Dict[str, int]:
        """Get a summary of taint analysis results."""
        return {
            'total_tainted_variables': len(self.tainted_variables),
            'total_tainted_functions': len(self.tainted_functions),
            'total_taint_sources': len(self.taint_sources),
            'total_taint_flows': len(self._get_taint_flows())
        } 