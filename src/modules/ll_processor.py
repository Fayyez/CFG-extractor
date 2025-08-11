"""
LLVM IR File Processor

Main orchestrator module that coordinates IR loading, region identification,
taint analysis, and IR pruning for building control flow graphs.
"""

from typing import Dict, List, Optional
from pathlib import Path
import time
import json

from .ir_loader import IRLoader
from .region_identifier import RegionIdentifier
from .taint_tracker import TaintTracker
from .ir_pruner import IRPruner


class LLVMFileProcessor:
    """Main processor for LLVM IR files focused on input processing analysis."""
    
    def __init__(self, ll_file_path: str, output_dir: str = None):
        """Initialize the processor with input file and output directory."""
        self.ll_file_path = Path(ll_file_path)
        self.output_dir = Path(output_dir) if output_dir else self.ll_file_path.parent / "processed"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Analysis components
        self.ir_loader = None
        self.region_identifier = None
        self.taint_tracker = None
        self.ir_pruner = None
        
        # Results
        self.analysis_results = {}
        
    def process(self, enable_verbose: bool = True) -> Dict[str, any]:
        """
        Main processing pipeline that performs all analysis phases.
        
        Returns comprehensive analysis results and paths to generated files.
        """
        if enable_verbose:
            print(f"[PROCESSOR] Starting analysis of {self.ll_file_path}")
            print(f"[PROCESSOR] Output directory: {self.output_dir}")
        
        start_time = time.time()
        
        try:
            # Phase 1: Load and parse LLVM IR
            if enable_verbose:
                print("\n=== Phase 1: IR Loading ===")
            self._load_ir()
            
            # Phase 2: Identify input processing regions
            if enable_verbose:
                print("\n=== Phase 2: Region Identification ===")
            region_results = self._identify_regions()
            
            # Phase 3: Perform taint analysis
            if enable_verbose:
                print("\n=== Phase 3: Taint Analysis ===")
            taint_results = self._perform_taint_analysis()
            
            # Phase 4: Prune IR
            if enable_verbose:
                print("\n=== Phase 4: IR Pruning ===")
            pruning_results = self._prune_ir()
            
            # Phase 5: Generate analysis report
            if enable_verbose:
                print("\n=== Phase 5: Report Generation ===")
            report_path = self._generate_report()
            
            end_time = time.time()
            processing_time = end_time - start_time
            
            self.analysis_results = {
                'success': True,
                'input_file': str(self.ll_file_path),
                'output_directory': str(self.output_dir),
                'processing_time_seconds': processing_time,
                'region_analysis': region_results,
                'taint_analysis': taint_results,
                'pruning_results': pruning_results,
                'report_path': report_path,
                'reduced_ir_path': pruning_results.get('output_path'),
                'summary': self._generate_summary()
            }
            
            if enable_verbose:
                print(f"\n[PROCESSOR] Analysis completed in {processing_time:.2f} seconds")
                print(f"[PROCESSOR] Reduced IR saved to: {pruning_results.get('output_path')}")
                print(f"[PROCESSOR] Analysis report: {report_path}")
            
            return self.analysis_results
            
        except Exception as e:
            error_msg = f"Error during processing: {str(e)}"
            if enable_verbose:
                print(f"[ERROR] {error_msg}")
            
            return {
                'success': False,
                'error': error_msg,
                'input_file': str(self.ll_file_path),
                'processing_time_seconds': time.time() - start_time
            }
    
    def _load_ir(self):
        """Load and parse the LLVM IR file."""
        self.ir_loader = IRLoader(str(self.ll_file_path))
        
        if not self.ir_loader.load_ir():
            raise RuntimeError("Failed to load LLVM IR file")
        
        print(f"[IR LOADER] Loaded {len(self.ir_loader.functions)} functions")
        print(f"[IR LOADER] Found {len(self.ir_loader.basic_blocks)} basic blocks")
        print(f"[IR LOADER] Found {len(self.ir_loader.global_variables)} global variables")
    
    def _identify_regions(self) -> Dict[str, any]:
        """Identify input processing and validation regions."""
        self.region_identifier = RegionIdentifier(self.ir_loader)
        region_results = self.region_identifier.identify_input_regions()
        
        print(f"[REGION ID] Found {len(region_results['input_sources'])} input sources")
        print(f"[REGION ID] Found {len(region_results['validation_sinks'])} validation sinks")
        print(f"[REGION ID] Identified {len(region_results['tainted_blocks'])} tainted blocks")
        
        return region_results
    
    def _perform_taint_analysis(self) -> Dict[str, any]:
        """Perform recursive taint tracking analysis."""
        self.taint_tracker = TaintTracker(self.ir_loader, self.region_identifier)
        taint_results = self.taint_tracker.perform_taint_analysis()
        
        summary = self.taint_tracker.get_taint_summary()
        print(f"[TAINT TRACKER] Identified {summary['total_tainted_variables']} tainted variables")
        print(f"[TAINT TRACKER] Identified {summary['total_tainted_functions']} tainted functions")
        print(f"[TAINT TRACKER] Found {summary['total_taint_flows']} taint flows")
        
        return taint_results
    
    def _prune_ir(self) -> Dict[str, any]:
        """Prune the IR to retain only relevant code."""
        self.ir_pruner = IRPruner(self.ir_loader, self.region_identifier, self.taint_tracker)
        
        # Generate output path for reduced IR
        output_filename = self.ll_file_path.stem + "_reduced.ll"
        output_path = self.output_dir / output_filename
        
        pruning_results = self.ir_pruner.prune_ir(str(output_path))
        
        stats = pruning_results['pruning_stats']
        print(f"[IR PRUNER] Retained {stats['retained_functions']}/{stats['original_functions']} functions")
        print(f"[IR PRUNER] Function reduction: {stats['function_reduction_percent']:.1f}%")
        print(f"[IR PRUNER] Block reduction: {stats['block_reduction_percent']:.1f}%")
        
        return pruning_results
    
    def _generate_report(self) -> str:
        """Generate a comprehensive analysis report."""
        report_path = self.output_dir / f"{self.ll_file_path.stem}_analysis_report.json"
        
        report_data = {
            'analysis_metadata': {
                'input_file': str(self.ll_file_path),
                'analysis_timestamp': time.time(),
                'processor_version': '1.0'
            },
            'ir_statistics': {
                'total_functions': len(self.ir_loader.functions),
                'total_basic_blocks': len(self.ir_loader.basic_blocks),
                'total_global_variables': len(self.ir_loader.global_variables)
            },
            'input_processing_analysis': {
                'input_apis_found': self.ir_loader.get_input_api_calls(),
                'validation_patterns': self.ir_loader.get_validation_patterns(),
                'critical_functions': self.region_identifier.get_critical_functions() if self.region_identifier else []
            },
            'taint_analysis_summary': self.taint_tracker.get_taint_summary() if self.taint_tracker else {},
            'pruning_statistics': self.ir_pruner.pruning_stats if self.ir_pruner else {},
            'cfg_preparation': {
                'reduced_ir_ready': True,
                'retained_functions': list(self.ir_pruner.retained_functions) if self.ir_pruner else [],
                'removed_functions': list(self.ir_pruner.get_removed_functions()) if self.ir_pruner else []
            }
        }
        
        with open(report_path, 'w') as f:
            json.dump(report_data, f, indent=2, default=str)
        
        print(f"[REPORT] Analysis report saved to {report_path}")
        return str(report_path)
    
    def _generate_summary(self) -> Dict[str, any]:
        """Generate a high-level summary of the analysis."""
        if not all([self.ir_loader, self.region_identifier, self.taint_tracker, self.ir_pruner]):
            return {'error': 'Analysis incomplete'}
        
        original_size = self.ll_file_path.stat().st_size
        reduced_path = self.output_dir / f"{self.ll_file_path.stem}_reduced.ll"
        reduced_size = reduced_path.stat().st_size if reduced_path.exists() else 0
        
        return {
            'original_file_size_kb': original_size // 1024,
            'reduced_file_size_kb': reduced_size // 1024,
            'size_reduction_percent': ((original_size - reduced_size) / original_size * 100) if original_size > 0 else 0,
            'functions_retained': len(self.ir_pruner.retained_functions),
            'functions_removed': len(self.ir_pruner.get_removed_functions()),
            'tainted_variables': len(self.taint_tracker.tainted_variables),
            'input_processing_regions_found': len(self.region_identifier.input_sources),
            'validation_sinks_found': len(self.region_identifier.validation_sinks),
            'ready_for_cfg_construction': True
        }
    
    def get_reduced_ir_path(self) -> Optional[str]:
        """Get the path to the reduced IR file."""
        if self.analysis_results and self.analysis_results.get('success'):
            return self.analysis_results.get('reduced_ir_path')
        return None
    
    def get_tainted_functions(self) -> List[str]:
        """Get the list of functions identified as tainted."""
        if self.taint_tracker:
            return list(self.taint_tracker.tainted_functions)
        return []
    
    def get_input_sources(self) -> List[str]:
        """Get the list of basic blocks identified as input sources."""
        if self.region_identifier:
            return list(self.region_identifier.input_sources)
        return []
    
    def export_cfg_data(self) -> Dict[str, any]:
        """Export data suitable for CFG construction."""
        if not self.region_identifier:
            return {}
        
        return {
            'call_graph': self.ir_loader.get_call_graph(),
            'dependency_graph_edges': list(self.region_identifier.dependency_graph.edges(data=True)),
            'tainted_functions': self.get_tainted_functions(),
            'input_sources': self.get_input_sources(),
            'validation_sinks': list(self.region_identifier.validation_sinks),
            'reduced_ir_path': self.get_reduced_ir_path()
        }


# Convenience function for direct usage
def process_ll_file(ll_file_path: str, output_dir: str = None, verbose: bool = True) -> Dict[str, any]:
    """
    Process a single LLVM IR file for input processing analysis.
    
    Args:
        ll_file_path: Path to the .ll file to process
        output_dir: Output directory for generated files (optional)
        verbose: Enable verbose output (default: True)
    
    Returns:
        Dictionary containing analysis results and file paths
    """
    processor = LLVMFileProcessor(ll_file_path, output_dir)
    return processor.process(enable_verbose=verbose) 