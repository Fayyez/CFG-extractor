from modules.CToLLVMConverter import CToLLVMConverter  # Assuming the class is saved in this file

folder_path = "./parsers-storage/cJSON"
main_file = "client.c"
converter = CToLLVMConverter(folder_path)
converter.convert_to_llvm(main_file_name=main_file)
