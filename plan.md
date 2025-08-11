# Static Analysis Tool – Development Plan

## 1. Vision
Build an end-to-end pipeline that, given the LLVM IR (​.ll​) of any C parser, automatically:
1. Locates code that handles **input processing & validation** (IPV).
2. Performs **recursive taint tracking** and other analyses to prune irrelevant IR, yielding a compact IR focused on IPV⁠-related logic. this would be the llvm f
3. Generates a **control-flow graph (CFG)** for the reduced IR.
4. Infers a **sample context-free grammar (CFG)** for the input language and outputs it in **canonical JSON**.

## 2. Milestones & Deliverables
| Phase | Goal | Key Tasks | Deliverables |
|-------|------|-----------|-------------|
| 0 | **Project Bootstrap** | • Set up repo structure<br>• Continuous integration & tests | Working skeleton, CI passing |
| 1 | **IR Loader & Pre-processing** | • Compile `.c` → `.ll` (existing)<br>• Implement `ir_loader.py` using *llvmlite* to parse `.ll` | Unit-tested IR loader |
| 2 | **Input Region Identification (IRI)** | • Signature-based detection of entry APIs (`fread`, `read`, etc.)<br>• Backward slicing from sinks to sources<br>• Data-/control-dependency graph construction | `region_identifier.py`, tests, docs |
| 3 | **Recursive Taint Tracking** | • Symbolic taint representation<br>• Forward propagation across SSA ops<br>• Inter-procedural propagation via call graph | `taint_tracker.py`, tests |
| 4 | **IR Pruning** | • Mark-and-sweep to retain tainted BBs/functions<br>• Emit reduced `.ll` | `ir_pruner.py`, benchmark results |
| 5 | **CFG Builder** | • Construct CFG with *networkx*<br>• Export as DOT/JSON | `cfg_builder.py`, sample graphs |
| 6 | **Grammar Inference** | • Traverse CFG → derive productions<br>• Output canonical JSON format | `grammar_generator.py`, spec doc |


## 5. Research Notes
1. *Input API corpus*: `fread`, `read`, `recv`, `scanf`, file/stream wrappers.
2. *Validation patterns*: comparisons, regex libs, length checks.

---
*Last updated: 2025-07-30* 