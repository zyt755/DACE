import re
import os
from collections import defaultdict

def is_hex_in_brackets(s):
    return re.match(r'^\[0x[0-9a-fA-F]+\]$', s) is not None

def is_hex_assign(s):
    return re.match(r'^= 0x[0-9a-fA-F]+$', s) is not None

def memoize(func):
    cache = {}
    def wrapper(*args):
        if args in cache:
            return cache[args]
        result = func(*args)
        cache[args] = result
        return result
    return wrapper

@memoize
def is_zero_padded_match(a, b):
    a, b = a.lower(), b.lower()
    if a == b:
        return True
    shorter, longer = sorted([a, b], key=len)
    if not longer.startswith(shorter):
        return False
    padding = longer[len(shorter):]
    return (len(padding) >= 2 and all(c == '0' for c in padding)) or (len(padding) >= 2 and all(c == 'c' for c in padding))

def is_in_padded_match(a, b):
    a, b = a.lower(), b.lower()
    if a == b:
        return True
    shorter, longer = sorted([a, b], key=len)
    return shorter in longer

def read_file(filename):
    opt_num_dict = {}
    opt_code_dict = {}
    try:
        with open(filename, 'r', encoding='utf-8') as file:
            lines = file.readlines()
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                
                parts = line.split(':', 1)
                if len(parts) != 2:
                    continue
                addr = parts[0].strip()
                try:
                    int(addr, 16)
                except ValueError:
                    continue
                rest = parts[1].strip()
                split_result = rest.split(maxsplit=1)
                opt_num = split_result[0] if split_result else ""
                opt_code = split_result[1] if len(split_result) > 1 else ""
                opt_num_dict[addr] = opt_num
                opt_code_dict[addr] = opt_code
    except Exception as e:
        print(f"Error reading file {filename}: {e}")
    return opt_num_dict, opt_code_dict


def read_IDA_file(filename):
    address_list = []
    try:
        with open(filename, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or ':' not in line:
                    continue
                
                addr = line.split(':', 1)[0].strip()
                try:
                    int(addr, 16)
                    address_list.append(addr.lower())
                except ValueError:
                    continue
    except Exception as e:
        print(f"Error reading IDA file {filename}: {e}")
        
    return address_list


def read_Tady_file(filename):
    addresses = set()
    try:
        with open(filename, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip().lower()
                if not line:
                    continue
                try:
                    int(line, 16)
                    addresses.add(line)
                except ValueError:
                    continue
    except Exception as e:
        print(f"Error reading Tady file {filename}: {e}")
        
    return addresses


def find_special_ranges(Ghidra_opt_codes, binary_opt_nums):
    
    ghidra_addresses = set()
    for addr in Ghidra_opt_codes:
        opt_code = Ghidra_opt_codes.get(addr, "")
        has_uint = opt_code.strip().startswith('uint')
        has_brackets = is_hex_in_brackets(binary_opt_nums.get(addr, ""))
        if has_uint or has_brackets:
            ghidra_addresses.add(addr)
    if not ghidra_addresses:
        return []
    
    addr_ints = sorted([int(addr, 16) for addr in ghidra_addresses])
    
    merged = []
    if not addr_ints:
        return []
    current_start = current_end = addr_ints[0]
    for addr in addr_ints[1:]:
        if addr <= current_end + 4:
            current_end = max(current_end, addr + 3)
        else:
            merged.append((current_start, current_end))
            current_start = current_end = addr
    merged.append((current_start, current_end))
    return merged


@memoize
def is_padding_bytes(s):

    s = s.lower()
    s = ''.join(c for c in s if c.isalnum())
    return s and all(c == 'c' for c in s)

def compare_files(obj, Ghidra, binary, IDA, Tady, Disa, output_file):
    

    obj_opt_nums, obj_opt_codes = read_file(obj)
    
    Ghidra_opt_nums, Ghidra_opt_codes = read_file(Ghidra)
    
    binary_opt_nums, binary_opt_codes = read_file(binary)
    
    IDA_opt_nums, IDA_opt_codes = read_file(IDA)
    
    IDA_addresses = read_IDA_file(IDA)
    
    Tady_addresses = read_Tady_file(Tady)
    
    disa_addresses = read_Tady_file(Disa)

    special_ranges = find_special_ranges(Ghidra_opt_codes, binary_opt_nums)
    special_addrs = set()
    for start, end in special_ranges:
        for addr in range(start, end + 1):
            special_addrs.add(addr)

    print(f"确定地址范围...")
    all_addresses = set()
    all_addresses.update(obj_opt_nums.keys())
    # all_addresses.update(Ghidra_opt_nums.keys())
    # all_addresses.update(binary_opt_nums.keys())
    all_addresses.update(IDA_opt_nums.keys())
    all_addresses.update(Tady_addresses)
    all_addresses.update(disa_addresses)
    
    if not all_addresses:

        return
    
    all_addr_ints = {int(addr, 16) for addr in all_addresses}
    min_addr = min(all_addr_ints)
    max_addr = max(all_addr_ints)
    
    addr_in_obj = {int(addr, 16) for addr in obj_opt_nums}
    addr_in_ghidra = {int(addr, 16) for addr in Ghidra_opt_nums}
    addr_in_binary = {int(addr, 16) for addr in binary_opt_nums}
    addr_in_ida = {int(addr, 16) for addr in IDA_opt_nums}
    addr_in_Tady = {int(addr, 16) for addr in Tady_addresses}
    addr_in_disa = {int(addr, 16) for addr in disa_addresses}

    results = []
    
    for current_addr in sorted(all_addr_ints):
        hex_addr = format(current_addr, 'x').lower()
        IDA_num = IDA_opt_nums.get(hex_addr, "cc")
        obj_num = obj_opt_nums.get(hex_addr, "cc")
        ghidra_num = Ghidra_opt_nums.get(hex_addr, "cc")
        binary_num = binary_opt_nums.get(hex_addr, "cc")

        Tady_exists = "Yes" if (current_addr in addr_in_Tady and current_addr in addr_in_ida) else "No"
        Tady_match = Tady_exists

        Disa_exists = "Yes" if (current_addr in addr_in_disa and current_addr in addr_in_ida) else "No"
        Disa_match = Disa_exists

        Disa_Tady_match = "Yes" if (current_addr in addr_in_disa and current_addr in addr_in_Tady) else "No"

        all_padding = (
            is_padding_bytes(IDA_num) and 
            is_padding_bytes(obj_num) and 
            is_padding_bytes(ghidra_num) and 
            is_padding_bytes(binary_num)
        )

        obj_ghidra_match = "Yes" if is_zero_padded_match(obj_num, ghidra_num) else "No"
        IDA_Obj_match = "Yes" if is_zero_padded_match(IDA_num, obj_num) else "No"
        IDA_ghidra_match = "Yes" if is_zero_padded_match(IDA_num, ghidra_num) else "No"

        if '…' in binary_num:
            binary_prefix = binary_num.split('…')[0]
            obj_bin_match = "Yes" if is_in_padded_match(obj_num, binary_prefix) else "No"
            ghidra_bin_match = "Yes" if is_in_padded_match(ghidra_num, binary_prefix) else "No"
            IDA_bin_match = "Yes" if is_in_padded_match(IDA_num, binary_prefix) else "No"
            obj_ghidra_match = "Yes" if is_in_padded_match(obj_num, ghidra_num) else "No"
            IDA_Obj_match = "Yes" if is_in_padded_match(IDA_num, obj_num) else "No"
            IDA_ghidra_match = "Yes" if is_in_padded_match(IDA_num, ghidra_num) else "No"
        else:
            obj_bin_match = "Yes" if is_zero_padded_match(obj_num, binary_num) else "No"
            ghidra_bin_match = "Yes" if is_zero_padded_match(ghidra_num, binary_num) else "No"
            IDA_bin_match = "Yes" if is_zero_padded_match(IDA_num, binary_num) else "No"

        all_match = "Yes" if all([
            obj_ghidra_match == "Yes",
            obj_bin_match == "Yes",
            ghidra_bin_match == "Yes",
            Tady_match == "Yes",
            IDA_Obj_match == "Yes",
            Disa_match == "Yes",
            Disa_Tady_match == "Yes"
        ]) else "No"

        comment = ""
        if current_addr in special_addrs:
            all_match = "Yes"
            obj_ghidra_match = "Yes"
            obj_bin_match = "Yes"
            ghidra_bin_match = "Yes"
            IDA_Obj_match = "Yes"
            IDA_ghidra_match = "Yes"
            IDA_bin_match = "Yes"
            Tady_match = "Yes"
            Disa_match = "Yes"
            Disa_Tady_match = "Yes"
            comment = "Table format"
        elif ghidra_bin_match == "Yes" and all_match == "No" and hex_addr in IDA_opt_codes and "(bad)" in IDA_opt_codes[hex_addr]:
            all_match = "Yes"
            obj_ghidra_match = "Yes"
            obj_bin_match = "Yes"
            ghidra_bin_match = "Yes"
            IDA_Obj_match = "Yes"
            IDA_ghidra_match = "Yes"
            IDA_bin_match = "Yes"
            Tady_match = "Yes"
            Disa_match = "Yes"
            Disa_Tady_match = "Yes"
            comment = "Objdump is wrong"
        elif all_padding and Tady_match == "No" and all_match == "No" and IDA_Obj_match == "Yes" and obj_ghidra_match == "Yes" and obj_bin_match == "Yes" and ghidra_bin_match == "Yes" and IDA_ghidra_match == "Yes" and IDA_bin_match == "Yes":
            Tady_match = "Yes"
            all_match = "Yes"
            Disa_match = "Yes"
            Disa_Tady_match = "Yes"
            comment = "Padding bytes (cc)"
        elif hex_addr in obj_opt_nums.keys() and 'nop' in obj_opt_codes.get(hex_addr, "cc") and hex_addr not in Ghidra_opt_nums and hex_addr not in binary_opt_nums and hex_addr not in IDA_opt_nums and current_addr not in addr_in_Tady and current_addr not in addr_in_disa: 
            all_match = "Yes"
            obj_ghidra_match = "Yes"
            obj_bin_match = "Yes"
            ghidra_bin_match = "Yes"
            IDA_Obj_match = "Yes"
            IDA_ghidra_match = "Yes"
            IDA_bin_match = "Yes"
            Tady_match = "Yes"
            Disa_match = "Yes"
            Disa_Tady_match = "Yes"
            comment = "Objdump is wrong"

        results.append(f"{hex_addr}\t{obj_num}\t{ghidra_num}\t{binary_num}\t{IDA_num}\t{all_match}\t{Disa_match}\t{Tady_match}\t{IDA_Obj_match}\t{obj_ghidra_match}\t{obj_bin_match}\t{ghidra_bin_match}\t{IDA_ghidra_match}\t{IDA_bin_match}\t{Disa_Tady_match}\t{comment}")
    
    with open(output_file, 'w', encoding='utf-8') as outfile:
        outfile.write("Address\tObj_Opt_nums\tGhidra_Opt_nums\tBinary_Opt_nums\tIDA_Opt_nums\tAll_Match\tIDA_Disa_Match\tIDA_Tady_Match\tIDA_Obj_Match\tObj_Ghidra_Match\tObj_Binary_Match\tGhidra_Binary_Match\tIDA_Ghidra_Match\tIDA_Binary_Match\tDisa_Tady_match\tComment\n")
        outfile.write("\n".join(results))

def main():
    dir_path = "../WildDataset/"


    IDA_path = dir_path + "IDA/"
    Objdump_path = dir_path + "Objdump/"
    Ninja_path = dir_path + "Ninja/"
    Ghidra_path = dir_path + "Ghidra/"
    Tady_path = dir_path + "Tady/"
    Disa_path = dir_path + "Disa/"
    output_dir = dir_path + "Final_Compare/"

    for IDA_file in os.listdir(IDA_path):

        # if IDA_file != "IDA_libv8.so.txt":
        #     continue

        # if "ClipUp.exe" not in IDA_file:
        #     continue

        IDA_filename = os.path.join(IDA_path, IDA_file)
        print(IDA_filename)

        Objdump_file = "obj" + IDA_file[3:]
        Objdump_filename = os.path.join(Objdump_path, Objdump_file)
        print(Objdump_filename)
        if not os.path.exists(Objdump_filename):
            print(f"error: file {Objdump_filename} does not exist")
            continue

        Ninja_file = "Binary_Ninja" + IDA_file[3:]
        Ninja_filename = os.path.join(Ninja_path, Ninja_file)
        print(Ninja_filename)
        if not os.path.exists(Ninja_filename):
            print(f"error: file {Ninja_filename} does not exist")
            continue
        
        Ghidra_file = "Ghidra" + IDA_file[3:]
        Ghidra_filename = os.path.join(Ghidra_path, Ghidra_file)
        print(Ghidra_filename)
        if not os.path.exists(Ghidra_filename):
            print(f"error: file {Ghidra_filename} does not exist")
            continue
        
        Tady_file = "Tady" + IDA_file[3:]
        Tady_filename = os.path.join(Tady_path, Tady_file)
        print(Tady_filename)
        if not os.path.exists(Tady_filename):
            print(f"error: file {Tady_filename} does not exist")
            continue

        Disa_file = "Disa" + IDA_file[3:]
        Disa_filename = os.path.join(Disa_path, Disa_file)
        print(Disa_filename)
        if not os.path.exists(Disa_filename):
            print(f"error: file {Disa_filename} does not exist")
            continue
    
        if not os.path.exists(output_dir):
            os.mkdir(output_dir)
            print(f"create: {output_dir}")

        output_file = output_dir + IDA_file[4: ]


        compare_files(Objdump_filename, Ghidra_filename, Ninja_filename, IDA_filename, Tady_filename, Disa_filename, output_file)

if __name__ == "__main__":

    main()

