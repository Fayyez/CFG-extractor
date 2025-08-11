"""
Input Region Identifier Module

This module identifies code regions responsible for input processing and validation
using backward slicing and dependency analysis.
"""

from typing import Dict, List, Set, Tuple, Optional
from .ir_loader import IRLoader
import networkx as nx


class RegionIdentifier:
    """Identifies input processing and validation regions in LLVM IR."""
    
    def __init__(self, ir_loader: IRLoader):
        """Initialize with an IRLoader instance."""
        self.ir_loader = ir_loader
        self.input_sources = set()
        self.validation_sinks = set()
        self.tainted_blocks = set()
        self.dependency_graph = nx.DiGraph()
        
    def identify_input_regions(self) -> Dict[str, any]:
        """Main method to identify input processing regions."""
        # Step 1: Identify input sources (API calls)
        input_apis = self.ir_loader.get_input_api_calls()
        self._collect_input_sources(input_apis)
        
        # Step 2: Identify validation sinks
        validation_patterns = self.ir_loader.get_validation_patterns()
        self._collect_validation_sinks(validation_patterns)
        
        # Step 3: Build dependency graph
        self._build_dependency_graph()
        
        # Step 4: Perform backward slicing from sinks to sources
        self._perform_backward_slicing()
        
        return {
            'input_sources': list(self.input_sources),
            'validation_sinks': list(self.validation_sinks),
            'tainted_blocks': list(self.tainted_blocks),
            'dependency_edges': list(self.dependency_graph.edges())
        }
    
    def _collect_input_sources(self, input_apis: Dict[str, List[Dict]]):
        """Collect basic blocks containing input API calls."""
        for category, calls in input_apis.items():
            for call in calls:
                bb_key = f"{call['calling_function']}::{call['basic_block']}"
                self.input_sources.add(bb_key)
                print(f"[INPUT SOURCE] {bb_key} - {call['called_function']}")
    
    def _collect_validation_sinks(self, validation_patterns: List[Dict]):
        """Collect basic blocks containing validation patterns."""
        for pattern in validation_patterns:
            bb_key = pattern['basic_block']
            self.validation_sinks.add(bb_key)
            print(f"[VALIDATION SINK] {bb_key} - {pattern['type']}")
    
    def _build_dependency_graph(self):
        """Build data and control dependency graph."""
        # Add all basic blocks as nodes
        for bb_key in self.ir_loader.basic_blocks.keys():
            self.dependency_graph.add_node(bb_key)
        
        # Add control flow edges
        self._add_control_flow_edges()
        
        # Add data dependency edges
        self._add_data_dependency_edges()
    
    def _add_control_flow_edges(self):
        """Add control flow edges to the dependency graph."""
        # Check if we have parsed IR or text-based analysis
        if self.ir_loader.module is not None:
            # Use parsed LLVM IR objects
            self._add_control_flow_edges_parsed()
        else:
            # Use text-based analysis data
            self._add_control_flow_edges_text()
    
    def _add_control_flow_edges_parsed(self):
        """Add control flow edges using parsed LLVM IR objects."""
        for func_name, func_info in self.ir_loader.functions.items():
            if func_info['is_declaration']:
                continue
                
            func = func_info['function']
            
            for bb in func.blocks:
                current_bb_key = f"{func_name}::{bb.name}"
                
                # Get terminator instruction to find successors
                terminator = None
                for instr in bb.instructions:
                    if instr.opcode in ['br', 'switch', 'ret']:
                        terminator = instr
                        break
                
                if terminator and terminator.opcode == 'br':
                    # Parse branch instruction to find successors
                    instr_str = str(terminator)
                    
                    if 'label' in instr_str:
                        # Extract basic block labels
                        import re
                        labels = re.findall(r'label %(\w+)', instr_str)
                        for label in labels:
                            successor_bb_key = f"{func_name}::{label}"
                            if successor_bb_key in self.ir_loader.basic_blocks:
                                self.dependency_graph.add_edge(current_bb_key, successor_bb_key, type='control_flow')
    
    def _add_control_flow_edges_text(self):
        """Add control flow edges using text-based analysis data."""
        import re
        
        for bb_key, bb_info in self.ir_loader.basic_blocks.items():
            func_name = bb_info['function']
            
            # Look for branch instructions in the basic block
            for instr in bb_info['instructions']:
                instr_str = instr['instruction']
                
                # Check for branch instructions
                if instr_str.strip().startswith('br '):
                    if 'label' in instr_str:
                        # Extract basic block labels
                        labels = re.findall(r'label %(\w+)', instr_str)
                        for label in labels:
                            successor_bb_key = f"{func_name}::{label}"
                            if successor_bb_key in self.ir_loader.basic_blocks:
                                self.dependency_graph.add_edge(bb_key, successor_bb_key, type='control_flow')
    
    def _add_data_dependency_edges(self):
        """Add data dependency edges based on def-use chains."""
        # Track variable definitions and uses across basic blocks
        var_defs = {}  # variable -> basic_block_key
        var_uses = {}  # variable -> [basic_block_keys]
        
        for bb_key, bb_info in self.ir_loader.basic_blocks.items():
            for instr in bb_info['instructions']:
                instr_str = instr['instruction']
                
                # Simple pattern matching for SSA variables
                # Look for definitions (assignments)
                if '=' in instr_str and '%' in instr_str:
                    # Extract defined variable
                    import re
                    def_match = re.match(r'\s*(%\w+)\s*=', instr_str)
                    if def_match:
                        var_name = def_match.group(1)
                        var_defs[var_name] = bb_key
                
                # Look for uses of variables
                import re
                used_vars = re.findall(r'(%\w+)', instr_str)
                for var in used_vars:
                    if var not in var_uses:
                        var_uses[var] = []
                    if bb_key not in var_uses[var]:
                        var_uses[var].append(bb_key)
        
        # Create data dependency edges
        for var, use_blocks in var_uses.items():
            if var in var_defs:
                def_block = var_defs[var]
                for use_block in use_blocks:
                    if def_block != use_block:
                        self.dependency_graph.add_edge(def_block, use_block, type='data_dependency', variable=var)
    
    def _perform_backward_slicing(self):
        """Perform backward slicing from validation sinks to input sources."""
        # Start from validation sinks and traverse backwards
        visited = set()
        to_visit = list(self.validation_sinks)
        
        while to_visit:
            current_bb = to_visit.pop()
            if current_bb in visited:
                continue
                
            visited.add(current_bb)
            self.tainted_blocks.add(current_bb)
            
            # Add predecessors to visit list
            for pred in self.dependency_graph.predecessors(current_bb):
                if pred not in visited:
                    to_visit.append(pred)
        
        # Also include input sources
        self.tainted_blocks.update(self.input_sources)
        
        print(f"[BACKWARD SLICE] Identified {len(self.tainted_blocks)} tainted basic blocks")
    
    def get_tainted_functions(self) -> Set[str]:
        """Get the set of functions that contain tainted basic blocks."""
        tainted_functions = set()
        for bb_key in self.tainted_blocks:
            func_name = bb_key.split('::')[0]
            tainted_functions.add(func_name)
        return tainted_functions
    
    def get_untainted_blocks(self) -> Set[str]:
        """Get basic blocks that are not tainted."""
        all_blocks = set(self.ir_loader.basic_blocks.keys())
        return all_blocks - self.tainted_blocks
    
    def analyze_input_flow(self) -> Dict[str, List[str]]:
        """Analyze the flow from input sources to validation sinks."""
        input_flows = {}
        
        for source in self.input_sources:
            flows = []
            for sink in self.validation_sinks:
                try:
                    # Find shortest path from source to sink
                    path = nx.shortest_path(self.dependency_graph, source, sink)
                    flows.append({
                        'sink': sink,
                        'path': path,
                        'length': len(path)
                    })
                except nx.NetworkXNoPath:
                    # No path exists
                    continue
            
            if flows:
                input_flows[source] = flows
        
        return input_flows
    
    def get_critical_functions(self) -> List[str]:
        """Identify functions that are most critical for input processing."""
        function_importance = {}
        
        for bb_key in self.tainted_blocks:
            func_name = bb_key.split('::')[0]
            if func_name not in function_importance:
                function_importance[func_name] = 0
            function_importance[func_name] += 1
        
        # Sort by importance (number of tainted basic blocks)
        sorted_functions = sorted(function_importance.items(), key=lambda x: x[1], reverse=True)
        return [func for func, _ in sorted_functions] 