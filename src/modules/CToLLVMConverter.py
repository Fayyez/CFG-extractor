import os
import subprocess
from pathlib import Path

class CToLLVMConverter:
    def __init__(self, folder_path, output_dir=None):
        self.folder_path = Path(folder_path).resolve()
        if output_dir:
            self.output_dir = Path(output_dir).resolve()
            self.output_dir.mkdir(parents=True, exist_ok=True)
        else:
            self.output_dir = self.folder_path  # Output in same folder

    def get_c_and_header_files(self):
        """Collect all .c and .h files in the folder."""
        c_files = list(self.folder_path.glob("*.c"))
        h_files = list(self.folder_path.glob("*.h"))  # Not passed to compiler directly
        return c_files, h_files

    def convert_to_llvm(self, main_file_name=None):
        c_files, _ = self.get_c_and_header_files()

        if main_file_name:
            main_file = self.folder_path / main_file_name
            if not main_file.exists():
                raise FileNotFoundError(f"Main file {main_file_name} not found.")
            if main_file not in c_files:
                c_files.append(main_file)

        if not c_files:
            raise RuntimeError("No .c files found.")

        bc_files = []
        print("[*] Compiling .c files to .bc files...")
        for c_file in c_files:
            bc_file = self.output_dir / f"{c_file.stem}.bc"
            subprocess.run([
                "clang", "-emit-llvm", "-c", str(c_file),
                "-o", str(bc_file),
                "-I", str(self.folder_path)
            ], check=True)
            bc_files.append(bc_file)

        final_bc = self.output_dir / "final.bc"
        print("[*] Linking all .bc files...")
        subprocess.run([
            "llvm-link", *map(str, bc_files), "-o", str(final_bc)
        ], check=True)

        final_ll = self.output_dir / (
            Path(main_file_name).stem + ".ll" if main_file_name else "final.ll"
        )
        print("[*] Converting final.bc to LLVM IR (.ll)...")
        subprocess.run([
            "llvm-dis", str(final_bc), "-o", str(final_ll)
        ], check=True)

        print(f"[✔] LLVM IR generated at: {final_ll}")

# Example Usage:
# converter = CToLLVMConverter("path/to/folder")
# converter.convert_to_llvm("main.c")  # or just converter.convert_to_llvm()
