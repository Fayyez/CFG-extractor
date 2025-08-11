#!/usr/bin/env python3
"""
Example script demonstrating the LLVM IR file processor for input processing analysis.

This script shows how to use the LLVMFileProcessor to:
1. Identify input processing and validation regions
2. Perform recursive taint tracking  
3. Reduce IR file size for CFG construction

Usage:
    python src/process_llvm_example.py [input_ll_file] [output_dir]
"""

import sys
import argparse
from pathlib import Path

from modules.ll_processor import process_ll_file, LLVMFileProcessor


def main():
    parser = argparse.ArgumentParser(
        description="Process LLVM IR files for input processing analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    # Process with default output directory
    python src/process_llvm_example.py parsers-storage/cJSON/client.ll
    
    # Process with custom output directory
    python src/process_llvm_example.py parsers-storage/cJSON/client.ll ./output
    
    # Process the llvm-storage file
    python src/process_llvm_example.py llvm-storage/cJson_client.ll
        """
    )
    
    parser.add_argument(
        'input_file',
        nargs='?',
        default='parsers-storage/cJSON/client.ll',
        help='Path to the LLVM IR (.ll) file to process (default: parsers-storage/cJSON/client.ll)'
    )
    
    parser.add_argument(
        'output_dir',
        nargs='?',
        help='Output directory for processed files (default: [input_dir]/processed)'
    )
    
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Suppress verbose output'
    )
    
    parser.add_argument(
        '--demo',
        action='store_true',
        help='Run a comprehensive demo with detailed analysis'
    )
    
    args = parser.parse_args()
    
    # Validate input file
    input_path = Path(args.input_file)
    if not input_path.exists():
        print(f"Error: Input file '{args.input_file}' does not exist")
        print("\nAvailable .ll files:")
        for ll_file in Path('.').rglob('*.ll'):
            print(f"  {ll_file}")
        sys.exit(1)
    
    if not input_path.suffix == '.ll':
        print(f"Error: Input file must be a .ll file, got '{input_path.suffix}'")
        sys.exit(1)
    
    verbose = not args.quiet
    
    if args.demo:
        run_comprehensive_demo(args.input_file, args.output_dir, verbose)
    else:
        run_basic_processing(args.input_file, args.output_dir, verbose)


def run_basic_processing(input_file: str, output_dir: str = None, verbose: bool = True):
    """Run basic LLVM IR processing."""
    if verbose:
        print("=" * 60)
        print("LLVM IR File Processor - Basic Processing")
        print("=" * 60)
    
    # Process the file using the convenience function
    results = process_ll_file(input_file, output_dir, verbose)
    
    if results['success']:
        if verbose:
            print("\n" + "=" * 60)
            print("PROCESSING COMPLETED SUCCESSFULLY")
            print("=" * 60)
            
            summary = results['summary']
            print(f"Original file size: {summary['original_file_size_kb']} KB")
            print(f"Reduced file size: {summary['reduced_file_size_kb']} KB")
            print(f"Size reduction: {summary['size_reduction_percent']:.1f}%")
            print(f"Functions retained: {summary['functions_retained']}")
            print(f"Tainted variables found: {summary['tainted_variables']}")
            print(f"Input processing regions: {summary['input_processing_regions_found']}")
            
            print(f"\nReduced IR file: {results['reduced_ir_path']}")
            print(f"Analysis report: {results['report_path']}")
    else:
        print(f"ERROR: {results['error']}")
        sys.exit(1)


def run_comprehensive_demo(input_file: str, output_dir: str = None, verbose: bool = True):
    """Run a comprehensive demo with detailed analysis."""
    if verbose:
        print("=" * 60)
        print("LLVM IR File Processor - Comprehensive Demo")
        print("=" * 60)
    
    # Create processor instance for detailed control
    processor = LLVMFileProcessor(input_file, output_dir)
    
    # Run the processing pipeline
    results = processor.process(verbose)
    
    if not results['success']:
        print(f"ERROR: {results['error']}")
        sys.exit(1)
    
    if verbose:
        print("\n" + "=" * 60)
        print("DETAILED ANALYSIS RESULTS")
        print("=" * 60)
        
        # Show input processing analysis
        print("\n📥 INPUT PROCESSING ANALYSIS:")
        region_results = results['region_analysis']
        print(f"  • Input sources found: {len(region_results['input_sources'])}")
        print(f"  • Validation sinks found: {len(region_results['validation_sinks'])}")
        print(f"  • Tainted basic blocks: {len(region_results['tainted_blocks'])}")
        
        if region_results['input_sources']:
            print("  • Input source locations:")
            for source in region_results['input_sources'][:5]:  # Show first 5
                print(f"    - {source}")
            if len(region_results['input_sources']) > 5:
                print(f"    ... and {len(region_results['input_sources']) - 5} more")
        
        # Show taint analysis
        print("\n🔍 TAINT ANALYSIS:")
        taint_results = results['taint_analysis']
        print(f"  • Tainted variables: {len(taint_results['tainted_variables'])}")
        print(f"  • Tainted functions: {len(taint_results['tainted_functions'])}")
        print(f"  • Taint sources: {len(taint_results['taint_sources'])}")
        
        if taint_results['tainted_functions']:
            print("  • Critical tainted functions:")
            for func in taint_results['tainted_functions'][:10]:  # Show first 10
                print(f"    - {func}")
            if len(taint_results['tainted_functions']) > 10:
                print(f"    ... and {len(taint_results['tainted_functions']) - 10} more")
        
        # Show pruning results
        print("\n IR PRUNING RESULTS:")
        pruning_stats = results['pruning_results']['pruning_stats']
        print(f"  • Functions: {pruning_stats['retained_functions']}/{pruning_stats['original_functions']} retained ({pruning_stats['function_reduction_percent']:.1f}% reduction)")
        print(f"  • Basic blocks: {pruning_stats['retained_blocks']}/{pruning_stats['original_blocks']} retained ({pruning_stats['block_reduction_percent']:.1f}% reduction)")
        print(f"  • Global variables: {pruning_stats['retained_globals']}/{pruning_stats['original_globals']} retained ({pruning_stats['global_reduction_percent']:.1f}% reduction)")
        
        # Show CFG preparation info
        print("\n CFG CONSTRUCTION READINESS:")
        cfg_data = processor.export_cfg_data()
        print(f"  • Call graph nodes: {len(cfg_data.get('call_graph', {}))}")
        print(f"  • Dependency edges: {len(cfg_data.get('dependency_graph_edges', []))}")
        
        # File information
        print("\n GENERATED FILES:")
        print(f"  • Reduced IR: {results['reduced_ir_path']}")
        print(f"  • Analysis report: {results['report_path']}")
        print(f"  • Processing time: {results['processing_time_seconds']:.2f} seconds")
    

if __name__ == "__main__":
    main() 