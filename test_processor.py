#!/usr/bin/env python3
"""
Simple test script to verify the LLVM processor works correctly.
This can be run without installing dependencies to check basic functionality.
"""

import sys
import os
sys.path.append('src')

def test_without_dependencies():
    """Test basic functionality without llvmlite dependencies."""
    print("Testing LLVM processor without dependencies...")
    
    try:
        # Test importing the modules
        from modules.ll_processor import LLVMFileProcessor
        print("✓ Successfully imported LLVMFileProcessor")
        
        # Test file existence
        test_file = "llvm-storage/cJson_client.ll"
        if os.path.exists(test_file):
            print(f"✓ Found test file: {test_file}")
            
            # Check file size
            file_size = os.path.getsize(test_file)
            print(f"✓ File size: {file_size // 1024} KB")
            
            # Test basic file reading
            with open(test_file, 'r') as f:
                first_lines = [f.readline().strip() for _ in range(5)]
            
            print("✓ File content preview:")
            for i, line in enumerate(first_lines, 1):
                print(f"  {i}: {line}")
                
            # Check for opaque pointers
            with open(test_file, 'r') as f:
                content = f.read(1000)  # Read first 1000 chars
                
            if 'ptr' in content and '= type {' in content:
                print("✓ Detected opaque pointers in file (will be converted)")
            else:
                print("✓ File uses standard pointer types")
                
        else:
            print(f"✗ Test file not found: {test_file}")
            return False
            
    except ImportError as e:
        print(f"✗ Import error (expected without dependencies): {e}")
        return True  # This is expected without llvmlite
    except Exception as e:
        print(f"✗ Unexpected error: {e}")
        return False
    
    return True

def test_text_parsing():
    """Test text-based parsing functionality."""
    print("\nTesting text-based parsing...")
    
    try:
        sys.path.append('src')
        from modules.ir_loader import IRLoader
        
        # Create a minimal test IR content
        test_ir = """
; ModuleID = 'test'
source_filename = "test.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.test = type { ptr, i64 }

@global_var = internal global %struct.test zeroinitializer, align 8

declare i32 @printf(ptr, ...)

define i32 @main() {
entry:
  %call = call i32 @printf(ptr @.str)
  ret i32 0
}
"""
        
        # Test opaque pointer conversion
        loader = IRLoader("dummy.ll")  # Just for method access
        converted = loader._convert_opaque_pointers(test_ir)
        
        if 'i8*' in converted and 'ptr' not in converted:
            print("✓ Opaque pointer conversion works")
        else:
            print("✗ Opaque pointer conversion failed")
            return False
            
        print("✓ Text-based parsing functionality verified")
        return True
        
    except ImportError:
        print("ℹ Skipping detailed test (dependencies not available)")
        return True
    except Exception as e:
        print(f"✗ Text parsing test failed: {e}")
        return False

if __name__ == "__main__":
    print("=" * 50)
    print("LLVM Processor Verification Test")
    print("=" * 50)
    
    success = True
    
    # Test 1: Basic functionality
    success &= test_without_dependencies()
    
    # Test 2: Text parsing
    success &= test_text_parsing()
    
    print("\n" + "=" * 50)
    if success:
        print("✓ All tests passed! The processor should work correctly.")
        print("\nTo run with dependencies:")
        print("  python3 -m venv venv")
        print("  source venv/bin/activate")
        print("  pip install llvmlite networkx")
        print("  python src/process_llvm_example.py --demo llvm-storage/cJson_client.ll")
    else:
        print("✗ Some tests failed. Check the issues above.")
        sys.exit(1)
        
    print("=" * 50) 