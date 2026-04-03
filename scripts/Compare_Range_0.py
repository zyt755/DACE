import re
import time
from functools import lru_cache
import bisect
from collections import defaultdict
import concurrent.futures
import os

def parse_hex_address(addr_str):
    try:
        return int(addr_str, 16)
    except ValueError:
        print(f"warning: unrecognized addr: {addr_str}")
        return 0

def is_hex_in_brackets(s):
    return bool(re.match(r'^\[0x[0-9a-fA-F]+\]$', s))

def is_hex_assign(s):
    return bool(re.match(r'^0x[0-9a-fA-F]+$', s))

def generate_comparison_key(row):
    return (
        row["ida_Disa_match"],
        row["ida_Tady_match"],
        row["ida_obj_match"],
        row["obj_ghidra"],
        row["obj_binary"],
        row["ghidra_binary"],
        row["ida_ghidra_match"],
        row["ida_binary_match"],
        row["Disa_Tady_match"]
    )

def generate_relation_desc(key):
    ida_Disa_match, ida_Tady_match, IO_match, og, ob, gb, ig_match, ib_match, Disa_Tady_match = key

    # prefix_0 = "Disa==IDA, " if ida_Disa_match else "Disa!=IDA, "
    # prefix_1 = "Tady==IDA, " if ida_Tady_match else "Tady!=IDA, "

    relations = {
        "IDA-Objdump": IO_match,
        "IDA-Ghidra": ig_match,
        "IDA-Ninja": ib_match,
        "Objdump-Ghidra": og,
        "Objdump-Ninja": ob,
        "Ghidra-Ninja": gb,
        "IDA-Disa": ida_Disa_match,
        "IDA-Tady": ida_Tady_match,
        "Disa-Tady":Disa_Tady_match
    }

    groups = []
    visited = set()
    for software in ["IDA", "Objdump", "Ghidra", "Ninja"]:
        if software in visited:
            continue
        group = {software}
        visited.add(software)
        for other in ["IDA", "Objdump", "Ghidra", "Ninja"]:
            if other == software or other in visited:
                continue
            relation_key = f"{software}-{other}" if f"{software}-{other}" in relations else f"{other}-{software}"
            if relations.get(relation_key, False):
                group.add(other)
                visited.add(other)
        groups.append(group)

    if len(groups) == 1:
        suffix = "IDA==Objdump==Ghidra==Ninja"
    elif len(groups) == 2:
        if len(groups[0]) == 3 or len(groups[1]) == 3:
            g3 = groups[0] if len(groups[0]) == 3 else groups[1]
            g1 = groups[1] if len(groups[0]) == 3 else groups[0]
            suffix = f"({'=='.join(sorted(g3))})!=({'=='.join(sorted(g1))})"
        else:
            suffix = f"({'=='.join(sorted(groups[0]))})!=({'=='.join(sorted(groups[1]))})"
    elif len(groups) == 3:
        g2 = next(g for g in groups if len(g) == 2)
        g1s = [g for g in groups if len(g) == 1]
        suffix = f"({'=='.join(sorted(g2))})!=({'=='.join(sorted(g1s[0]))})!=({'=='.join(sorted(g1s[1]))})"
    elif len(groups) == 4:
        suffix = "IDA!=Objdump!=Ghidra!=Ninja"
    else:
        suffix = "Undefined Relationship"

    groups = []
    visited = set()
    for software in ["IDA", "Disa", "Tady"]:
        if software in visited:
            continue
        group = {software}
        visited.add(software)
        for other in ["IDA", "Disa", "Tady"]:
            if other == software or other in visited:
                continue
            relation_key = f"{software}-{other}" if f"{software}-{other}" in relations else f"{other}-{software}"
            if relations.get(relation_key, False):
                group.add(other)
                visited.add(other)
        groups.append(group)

    if len(groups) == 1:
        prefix = "IDA==Disa==Tady"
    elif len(groups) == 2:
        if len(groups[0]) == 2 or len(groups[1]) == 2:
            g3 = groups[0] if len(groups[0]) == 2 else groups[1]
            g1 = groups[1] if len(groups[0]) == 2 else groups[0]
            prefix = f"({'=='.join(sorted(g3))})!=({'=='.join(sorted(g1))})"
        else:
            prefix = f"({'=='.join(sorted(groups[0]))})!=({'=='.join(sorted(groups[1]))})"
    elif len(groups) == 3:
        prefix = "IDA!=Disa!=Tady"        
    else:
        prefix = "Undefined Relationship"

    return prefix + " " + suffix

def read_file(filename):
    print(f"read file: {filename}")
    start_time = time.time()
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
                rest = parts[1].strip()
                split_result = rest.split(maxsplit=1)
                opt_num = split_result[0] if split_result else ""
                opt_code = split_result[1] if len(split_result) > 1 else ""
                opt_num_dict[addr] = opt_num
                opt_code_dict[addr] = opt_code
    except Exception as e:
        print(f"read file {filename} error: {e}")
    print(f"finish! time: {time.time() - start_time:.2f}s, total: {len(opt_num_dict)} records")
    return opt_num_dict, opt_code_dict

def read_Tady_file(filename):
    print(f"reading : {filename}")
    start_time = time.time()
    addresses = set()
    try:
        with open(filename, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip().lower()
                if line:
                    addresses.add(line)
    except Exception as e:
        print(f"read {filename} error: {e}")
    print(f"finish! time: {time.time() - start_time:.2f}s, total {len(addresses)} records")
    return addresses

CONTEXT_LINES = 5

def get_address_content(addr_dict, address):
    if isinstance(addr_dict, set):
        if address in addr_dict:
            return f"{address:x}: <Tady Address>"
        return ""

    if address in addr_dict:
        num, code = addr_dict[address]
        num = num.strip()
        code = code.strip()    
        if not num and not code:
            return ""        
        return f"{address:x}: {num} {code}".strip()
    return ""

def get_context_data_optimized(addr_dict, start_addr, end_addr, context_lines=CONTEXT_LINES):
    if isinstance(addr_dict, set):
        all_addrs = sorted(addr_dict)
    else:
        all_addrs = sorted(addr_dict.keys())
    if not all_addrs:
        return []
    start_idx = bisect.bisect_left(all_addrs, start_addr)
    end_idx = bisect.bisect_right(all_addrs, end_addr)
    
    before_start = max(0, start_idx - context_lines)
    after_end = min(len(all_addrs), end_idx + context_lines)
    
    context_before = all_addrs[before_start:start_idx]
    context_after = all_addrs[end_idx:after_end]
    
    context_contents = []

    for addr in context_before:
        content = get_address_content(addr_dict, addr)
        if content:
            context_contents.append(f"  {content} [left context]")

    for addr in range(start_addr, end_addr + 1):
        if addr in addr_dict:
            content = get_address_content(addr_dict, addr)
            if content:
                context_contents.append(f"  {content}")

    for addr in context_after:
        content = get_address_content(addr_dict, addr)
        if content:
            context_contents.append(f"  {content} [right context]")
    return context_contents

def get_special_range_context(addr_dict, start_addr, end_addr, context_lines=CONTEXT_LINES):

    if isinstance(addr_dict, set):
        all_addrs = sorted(addr_dict)
    else:
        all_addrs = sorted(addr_dict.keys())
    if not all_addrs:
        return []
    context_contents = []

    start_idx = bisect.bisect_left(all_addrs, start_addr)
    before_start = max(0, start_idx - context_lines)
    context_before = all_addrs[before_start:start_idx]
    for addr in context_before:
        content = get_address_content(addr_dict, addr)
        if content:
            context_contents.append(f"  {content} [left context]")
    for addr in range(start_addr, end_addr + 1):
        if addr in addr_dict:
            content = get_address_content(addr_dict, addr)
            if content:
                context_contents.append(f"  {content}")
    end_idx = bisect.bisect_right(all_addrs, end_addr)
    after_end = min(len(all_addrs), end_idx + context_lines)
    context_after = all_addrs[end_idx:after_end]
    for addr in context_after:
        content = get_address_content(addr_dict, addr)
        if content:
            context_contents.append(f"  {content} [right context]")
    return context_contents

def compare_in_range(IDA_filename, Objdump_filename, Ninja_filename, Ghidra_filename, Tady_filename, Disa_filename, FinalCompare_file, output_file):

    total_start_time = time.time()
    print("="*80)
    print("comparing...")
    print("="*80)
    
    print("\n[1/7] comparing...")
    start_time = time.time()
    all_lines = []
    try:
        with open(FinalCompare_file, "r", encoding='utf-8') as f:
            header = f.readline().strip().split("\t")
            lines = f.readlines()
            
            for line_num, line in enumerate(lines, start=1):
                if not line.strip():
                    continue
                parts = line.strip().split("\t")
                if len(parts) < 14:
                    continue
                    
                # all_lines.append({
                #     "original_line": line_num,
                #     "address": parse_hex_address(parts[0].strip()),
                #     "all_match": parts[6].strip() == "Yes",
                #     "ida_Tady_match": parts[7].strip() == "Yes",
                #     "ida_obj_match": parts[8].strip() == "Yes",
                #     "obj_ghidra": parts[9].strip() == "Yes",
                #     "obj_binary": parts[10].strip() == "Yes",
                #     "ghidra_binary": parts[11].strip() == "Yes",
                #     "ida_ghidra_match": parts[12].strip() == "Yes",
                #     "ida_binary_match": parts[13].strip() == "Yes"
                # })

                all_lines.append({
                    "original_line": line_num,
                    "address": parse_hex_address(parts[0].strip()),
                    "all_match": parts[5].strip() == "Yes",
                    "ida_Disa_match": parts[6].strip() == "Yes",
                    "ida_Tady_match": parts[7].strip() == "Yes",
                    "ida_obj_match": parts[8].strip() == "Yes",
                    "obj_ghidra": parts[9].strip() == "Yes",
                    "obj_binary": parts[10].strip() == "Yes",
                    "ghidra_binary": parts[11].strip() == "Yes",
                    "ida_ghidra_match": parts[12].strip() == "Yes",
                    "ida_binary_match": parts[13].strip() == "Yes",
                    "Disa_Tady_match": parts[14].strip() == "Yes"
                })
                
                if line_num % 1000 == 0:
                    print(f"finish {line_num} lines...")
    except Exception as e:
        print(f"\n error: {e}")
        import sys
        sys.exit(1)
    
    print(f"read {len(all_lines)} lines, time: {time.time() - start_time:.2f}s")
    

    start_time = time.time()
    
    all_lines.sort(key=lambda x: x["address"])
    
    for i in range(len(all_lines) - 1):
        all_lines[i]["physical_next"] = all_lines[i + 1]["address"]
    if all_lines:
        all_lines[-1]["physical_next"] = None
    
    start_time = time.time()
    rows = []
    for line in all_lines:
        if line["all_match"]:
            continue
            
        end_addr = line["physical_next"] - 1 if line["physical_next"] else line["address"]
        line["end_addr"] = end_addr
        line["comp_key"] = generate_comparison_key(line)
        rows.append(line)
    
    start_time = time.time()
    merged = []
    
    if rows:
        rows.sort(key=lambda x: x["address"])
        
        current = {
            "start": rows[0]["address"],
            "end": rows[0]["end_addr"],
            "key": rows[0]["comp_key"]
        }
        
        for row in rows[1:]:
            if (row["address"] == current["end"] + 1) and (row["comp_key"] == current["key"]):
                current["end"] = row["end_addr"]
            else:
                merged.append(current)
                current = {
                    "start": row["address"],
                    "end": row["end_addr"],
                    "key": row["comp_key"]
                }
        
        if current:
            merged.append(current)

    start_time = time.time()
    special_merged = []
    i = 0
    
    while i < len(merged):
        current = merged[i]

        if i + 1 < len(merged) and merged[i+1]["start"] <= current["end"] + 16:

            continuous_ranges = [current]
            end_idx = i
            
            while end_idx + 1 < len(merged) and merged[end_idx+1]["start"] <= merged[end_idx]["end"] + 16:
                continuous_ranges.append(merged[end_idx+1])
                end_idx += 1
            
            if len(continuous_ranges) > 1:
                overall_start = continuous_ranges[0]["start"]
                overall_end = continuous_ranges[-1]["end"]
                
                special_range = {
                    "is_special": True,
                    "overall_start": overall_start,
                    "overall_end": overall_end,
                    "ranges": continuous_ranges
                }
                special_merged.append(special_range)
                i = end_idx + 1
            else:
                special_merged.append(current)
                i += 1
        else:
            special_merged.append(current)
            i += 1

    start_time = time.time()
    obj_files = {'opt_num': {}, 'opt_code': {}}
    ghidra_files = {'opt_num': {}, 'opt_code': {}}
    binary_files = {'opt_num': {}, 'opt_code': {}}
    ida_files = {'opt_num': {}, 'opt_code': {}}
    
    def read_all_files():
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
            obj_future = executor.submit(read_file, Objdump_filename)
            ghidra_future = executor.submit(read_file, Ghidra_filename)
            binary_future = executor.submit(read_file, Ninja_filename)
            ida_future = executor.submit(read_file, IDA_filename)
            Tady_future = executor.submit(read_Tady_file, Tady_filename)
            Disa_future = executor.submit(read_Tady_file, Disa_filename)
            
            
            obj_files['opt_num'], obj_files['opt_code'] = obj_future.result()
            
            ghidra_files['opt_num'], ghidra_files['opt_code'] = ghidra_future.result()
            
            binary_files['opt_num'], binary_files['opt_code'] = binary_future.result()
            
            ida_files['opt_num'], ida_files['opt_code'] = ida_future.result()

            Tady_addrs = Tady_future.result()

            Disa_addrs = Disa_future.result()
            
            return Tady_addrs, Disa_addrs
    
    Tady_addrs, Disa_addrs = read_all_files()

    start_time = time.time()
    def clean_hex_address(addr_str):
        cleaned = ''.join(c for c in addr_str if c.isalnum())
        hex_only = ''.join(c for c in cleaned if c in '0123456789abcdefABCDEF')
        return hex_only if hex_only else '0'
    try:
        obj_addr_ints = {}
        for i, addr in enumerate(obj_files['opt_num']):
            try:
                clean_addr = clean_hex_address(addr)
                obj_addr_ints[int(clean_addr, 16)] = (
                    obj_files['opt_num'].get(addr, ""),
                    obj_files['opt_code'].get(addr, "")
                )
            except ValueError:
                print(f"warning: {addr}")
            if i % 10000 == 0 and i > 0:
                print(f"    analyzed {i} addr...")
        ghidra_addr_ints = {}
        for i, addr in enumerate(ghidra_files['opt_num']):
            try:
                clean_addr = clean_hex_address(addr)
                ghidra_addr_ints[int(clean_addr, 16)] = (
                    ghidra_files['opt_num'].get(addr, ""),
                    ghidra_files['opt_code'].get(addr, "")
                )
            except ValueError:
                print(f"warning: {addr}")
            if i % 10000 == 0 and i > 0:
                print(f"    analyzed {i}...")
        binary_addr_ints = {}
        for i, addr in enumerate(binary_files['opt_num']):
            try:
                clean_addr = clean_hex_address(addr)
                binary_addr_ints[int(clean_addr, 16)] = (
                    binary_files['opt_num'].get(addr, ""),
                    binary_files['opt_code'].get(addr, "")
                )
            except ValueError:
                print(f"warning: {addr}")
            if i % 10000 == 0 and i > 0:
                print(f"    analyzed {i} ...")
        ida_addr_ints = {}
        for i, addr in enumerate(ida_files['opt_num']):
            try:
                clean_addr = clean_hex_address(addr)
                ida_addr_ints[int(clean_addr, 16)] = (
                    ida_files['opt_num'].get(addr, ""),
                    ida_files['opt_code'].get(addr, "")
                )
            except ValueError:
                print(f"warning: {addr}")
            if i % 10000 == 0 and i > 0:
                print(f"    analyzed {i} ...")
        Tady_addr_ints = set()
        for i, addr in enumerate(Tady_addrs):
            try:
                clean_addr = clean_hex_address(addr)
                Tady_addr_ints.add(int(clean_addr, 16))
            except ValueError:
                print(f"warning: {addr}")
            if i % 10000 == 0 and i > 0:
                print(f"    analyzed {i} ...")
        Disa_addr_ints = set()
        for i, addr in enumerate(Disa_addrs):
            try:
                clean_addr = clean_hex_address(addr)
                Disa_addr_ints.add(int(clean_addr, 16))
            except ValueError:
                print(f"warning: {addr}")
            if i % 10000 == 0 and i > 0:
                print(f"     analyzed {i} ...")
    except Exception as e:
        print(f"error: {e}")
    start_time = time.time()
    enhanced_output = []

    batch_size = 100
    total_batches = (len(special_merged) + batch_size - 1) // batch_size

    for batch_start in range(0, len(special_merged), batch_size):
        batch_end = min(batch_start + batch_size, len(special_merged))
        current_batch = batch_start // batch_size + 1
        print(f"\nbatch {current_batch}/{total_batches} (range {batch_start+1}-{batch_end}/{len(special_merged)})...")
        
        batch_items = special_merged[batch_start:batch_end]
        batch_outputs = []
        
        for item_idx, item in enumerate(batch_items, 1):
            
            if item_idx % 10 == 0 or item_idx == len(batch_items):
                print(f"  - batch {current_batch}: item {item_idx}/{len(batch_items)}...")
            
            if item.get("is_special", False):
                overall_start = item["overall_start"]
                overall_end = item["overall_end"]
                ranges = item["ranges"]
                
                special_header = f"##{overall_start:x}-{overall_end:x}"
                
                sub_outputs = []
                
                for sub_range in ranges:
                    start = sub_range['start']
                    end = sub_range['end']
                    range_str = f"{start:x}-{end:x}" if start != end else f"{start:x}"
                    desc = generate_relation_desc(sub_range['key'])
                    
                    sub_output = f"#{range_str} {desc}"
                    sub_outputs.append(sub_output)
                
                obj_contents = []
                ghidra_contents = []
                binary_contents = []
                ida_contents = []
                Tady_contents = []
                Disa_contents = []

                
                addr_range = set(range(overall_start, overall_end + 1))
                
                obj_addrs_in_range = addr_range.intersection(obj_addr_ints.keys())
                ghidra_addrs_in_range = addr_range.intersection(ghidra_addr_ints.keys())
                binary_addrs_in_range = addr_range.intersection(binary_addr_ints.keys())
                ida_addrs_in_range = addr_range.intersection(ida_addr_ints.keys())
                Tady_addrs_in_range = addr_range.intersection(Tady_addr_ints)
                Disa_addrs_in_range = addr_range.intersection(Disa_addr_ints)
                
                for addr in sorted(obj_addrs_in_range):
                    content = get_address_content(obj_addr_ints, addr)
                    if content:
                        obj_contents.append(f"  {content}")
                
                for addr in sorted(ghidra_addrs_in_range):
                    content = get_address_content(ghidra_addr_ints, addr)
                    if content:
                        ghidra_contents.append(f"  {content}")
                
                for addr in sorted(binary_addrs_in_range):
                    content = get_address_content(binary_addr_ints, addr)
                    if content:
                        binary_contents.append(f"  {content}")
                
                for addr in sorted(ida_addrs_in_range):
                    content = get_address_content(ida_addr_ints, addr)
                    if content:
                        ida_contents.append(f"  {content}")
                
                for addr in sorted(Tady_addrs_in_range):
                    Tady_contents.append(f"  {addr:x}: <Tady Address>")
                
                for addr in sorted(Disa_addrs_in_range):
                    Disa_contents.append(f"  {addr:x}: <Disa Address>")

                obj_context = get_special_range_context(obj_addr_ints, overall_start, overall_end)
                if obj_context:
                    has_start_context = any("[left context]" in line for line in obj_context)
                    has_end_context = any("[right context]" in line for line in obj_context)
                    start_context_obj = [line for line in obj_context if "[left context]" in line]
                    end_context_obj = [line for line in obj_context if "[right context]" in line]
                    if start_context_obj:
                        obj_contents = start_context_obj + obj_contents
                    if end_context_obj:
                        obj_contents = obj_contents + end_context_obj
                
                ghidra_context = get_special_range_context(ghidra_addr_ints, overall_start, overall_end)
                if ghidra_context:
                    has_start_context = any("[left context]" in line for line in ghidra_context)
                    has_end_context = any("[right context]" in line for line in ghidra_context)
                    start_context_ghi = [line for line in ghidra_context if "[left context]" in line]
                    end_context_ghi = [line for line in ghidra_context if "[right context]" in line]
                    if start_context_ghi:
                        ghidra_contents = start_context_ghi + ghidra_contents
                    if end_context_ghi:
                        ghidra_contents = ghidra_contents + end_context_ghi
                    
                binary_context = get_special_range_context(binary_addr_ints, overall_start, overall_end)
                if binary_context:
                    has_start_context = any("[left context]" in line for line in binary_context)
                    has_end_context = any("[right context]" in line for line in binary_context)
                    start_context_bin = [line for line in binary_context if "[left context]" in line]
                    end_context_bin = [line for line in binary_context if "[right context]" in line]
                    if start_context_bin:
                        binary_contents = start_context_bin + binary_contents
                    if end_context_bin:
                        binary_contents = binary_contents + end_context_bin

                ida_context = get_special_range_context(ida_addr_ints, overall_start, overall_end)
                if ida_context:
                    has_start_context = any("[left context]" in line for line in ida_context)
                    has_end_context = any("[right context]" in line for line in ida_context)
                    start_context_ida = [line for line in ida_context if "[left context]" in line]
                    end_context_ida = [line for line in ida_context if "[right context]" in line]
                    if start_context_ida:
                        ida_contents = start_context_ida + ida_contents
                    if end_context_ida:
                        ida_contents = ida_contents + end_context_ida

                Tady_context = get_special_range_context(Tady_addr_ints, overall_start, overall_end)
                if Tady_context:
                    has_start_context = any("[left context]" in line for line in Tady_context)
                    has_end_context = any("[right context]" in line for line in Tady_context)
                    start_context_Tady = [line for line in Tady_context if "[left context]" in line]
                    end_context_Tady = [line for line in Tady_context if "[right context]" in line]
                    if start_context_Tady:
                        Tady_contents = start_context_Tady + Tady_contents
                    if end_context_Tady:
                        Tady_contents = Tady_contents + end_context_Tady

                Disa_context = get_special_range_context(Disa_addr_ints, overall_start, overall_end)
                if Disa_context:
                    has_start_context = any("[left context]" in line for line in Disa_context)
                    has_end_context = any("[right context]" in line for line in Disa_context)
                    start_context_Disa = [line for line in Disa_context if "[left context]" in line]
                    end_context_Disa = [line for line in Disa_context if "[right context]" in line]
                    if start_context_Disa:
                        Disa_contents = start_context_Disa + Disa_contents
                    if end_context_Disa:
                        Disa_contents = Disa_contents + end_context_Disa
                
                output_block = [
                    special_header,
                    "\n".join(sub_outputs),
                    "@Objdump:\n" + "\n".join(obj_contents) if obj_contents else "@Objdump:\nNone",
                    "@Ghidra:\n" + "\n".join(ghidra_contents) if ghidra_contents else "@Ghidra:\nNone",
                    "@BinaryNinja:\n" + "\n".join(binary_contents) if binary_contents else "@BinaryNinja:\None",
                    "@IDA:\n" + "\n".join(ida_contents) if ida_contents else "@IDA:\None",
                    "@Tady:\n" + "\n".join(Tady_contents) if Tady_contents else "@Tady:\None",
                    "@Disa:\n" + "\n".join(Disa_contents) if Disa_contents else "@Disa:\None"
                ]
                batch_outputs.append("\n".join(output_block))
            else:
                start = item['start']
                end = item['end']
                range_str = f"{start:x}-{end:x}" if start != end else f"{start:x}"
                desc = generate_relation_desc(item['key'])
                
                obj_contents = []
                ghidra_contents = []
                binary_contents = []
                ida_contents = []
                Tady_contents = []
                Disa_contents = []
                
                max_addresses = 1000
                if end - start > max_addresses:
                    print(f"警告: 范围 {range_str} 过大 ({end-start+1} 个地址)，限制为 {max_addresses} 个地址")
                    end = start + max_addresses - 1
                    
                addr_range = set(range(start, end + 1))
                
                obj_addrs_in_range = addr_range.intersection(obj_addr_ints.keys())
                ghidra_addrs_in_range = addr_range.intersection(ghidra_addr_ints.keys())
                binary_addrs_in_range = addr_range.intersection(binary_addr_ints.keys())
                ida_addrs_in_range = addr_range.intersection(ida_addr_ints.keys())
                Tady_addrs_in_range = addr_range.intersection(Tady_addr_ints)
                Disa_addrs_in_range = addr_range.intersection(Disa_addr_ints)
                
                for addr in sorted(obj_addrs_in_range):
                    content = get_address_content(obj_addr_ints, addr)
                    if content:
                        obj_contents.append(f"  {content}")
                
                for addr in sorted(ghidra_addrs_in_range):
                    content = get_address_content(ghidra_addr_ints, addr)
                    if content:
                        ghidra_contents.append(f"  {content}")
                
                for addr in sorted(binary_addrs_in_range):
                    content = get_address_content(binary_addr_ints, addr)
                    if content:
                        binary_contents.append(f"  {content}")
                
                for addr in sorted(ida_addrs_in_range):
                    content = get_address_content(ida_addr_ints, addr)
                    if content:
                        ida_contents.append(f"  {content}")
                
                for addr in sorted(Tady_addrs_in_range):
                    Tady_contents.append(f"  {addr:x}: <Tady Address>")

                for addr in sorted(Disa_addrs_in_range):
                    Disa_contents.append(f"  {addr:x}: <Disa Address>")
                
                obj_context = get_context_data_optimized(obj_addr_ints, start, end)
                if obj_context:
                    has_start_context = any("[left context]" in line for line in obj_context)
                    has_end_context = any("[right context]" in line for line in obj_context)
                    start_context_obj = [line for line in obj_context if "[left context]" in line]
                    end_context_obj = [line for line in obj_context if "[right context]" in line]
                    if start_context_obj:
                        obj_contents = start_context_obj + obj_contents
                    if end_context_obj:
                        obj_contents = obj_contents + end_context_obj
                
                ghidra_context = get_context_data_optimized(ghidra_addr_ints, start, end)
                if ghidra_context:
                    has_start_context = any("[left context]" in line for line in ghidra_context)
                    has_end_context = any("[right context]" in line for line in ghidra_context)
                    start_context_ghi = [line for line in ghidra_context if "[left context]" in line]
                    end_context_ghi = [line for line in ghidra_context if "[right context]" in line]
                    if start_context_ghi:
                        ghidra_contents = start_context_ghi + ghidra_contents
                    if end_context_ghi:
                        ghidra_contents = ghidra_contents + end_context_ghi
                    
                binary_context = get_context_data_optimized(binary_addr_ints, start, end)
                if binary_context:
                    has_start_context = any("[left context]" in line for line in binary_context)
                    has_end_context = any("[right context]" in line for line in binary_context)
                    start_context_bin = [line for line in binary_context if "[left context]" in line]
                    end_context_bin = [line for line in binary_context if "[right context]" in line]
                    if start_context_bin:
                        binary_contents = start_context_bin + binary_contents
                    if end_context_bin:
                        binary_contents = binary_contents + end_context_bin

                ida_context = get_context_data_optimized(ida_addr_ints, start, end)
                if ida_context:
                    has_start_context = any("[left context]" in line for line in ida_context)
                    has_end_context = any("[right context]" in line for line in ida_context)
                    start_context_ida = [line for line in ida_context if "[left context]" in line]
                    end_context_ida = [line for line in ida_context if "[right context]" in line]
                    if start_context_ida:
                        ida_contents = start_context_ida + ida_contents
                    if end_context_ida:
                        ida_contents = ida_contents + end_context_ida

                Tady_context = get_context_data_optimized(Tady_addr_ints, start, end)
                if Tady_context:
                    has_start_context = any("[left context]" in line for line in Tady_context)
                    has_end_context = any("[right context]" in line for line in Tady_context)
                    start_context_Tady = [line for line in Tady_context if "[left context]" in line]
                    end_context_Tady = [line for line in Tady_context if "[right context]" in line]
                    if start_context_Tady:
                        Tady_contents = start_context_Tady + Tady_contents
                    if end_context_Tady:
                        Tady_contents = Tady_contents + end_context_Tady

                Disa_context = get_context_data_optimized(Disa_addr_ints, start, end)
                if Disa_context:
                    has_start_context = any("[left context]" in line for line in Disa_context)
                    has_end_context = any("[right context]" in line for line in Disa_context)
                    start_context_Disa = [line.replace("Tady", "Disa") for line in Disa_context if "[left context]" in line]
                    end_context_Disa = [line.replace("Tady", "Disa") for line in Disa_context if "[right context]" in line]
                    if start_context_Disa:
                        Disa_contents = start_context_Disa + Disa_contents
                    if end_context_Disa:
                        Disa_contents = Disa_contents + end_context_Disa
                
                output_block = [
                    f"#{range_str} {desc}",
                    "@Objdump:\n" + "\n".join(obj_contents) if obj_contents else "@Objdump:\None",
                    "@Ghidra:\n" + "\n".join(ghidra_contents) if ghidra_contents else "@Ghidra:\None",
                    "@BinaryNinja:\n" + "\n".join(binary_contents) if binary_contents else "@BinaryNinja:\None",
                    "@IDA:\n" + "\n".join(ida_contents) if ida_contents else "@IDA:\None",
                    "@Tady:\n" + "\n".join(Tady_contents) if Tady_contents else "@Tady:\None",
                    "@Disa:\n" + "\n".join(Disa_contents) if Disa_contents else "@Disa:\None"
                ]
                batch_outputs.append("\n".join(output_block))
            
        enhanced_output.extend(batch_outputs)
        
        if batch_end == len(special_merged) or batch_end % 500 == 0:
            with open(output_file, "w", encoding='utf-8') as f:
                f.write("\n\n".join(enhanced_output))

    with open(output_file, "w", encoding='utf-8') as f:
        f.write("\n\n".join(enhanced_output))

    total_time = time.time() - total_start_time

def main():
 
    dir_path = "../WildDataset/"

    IDA_path = dir_path + "IDA/"
    Objdump_path = dir_path + "Objdump/"
    Ninja_path = dir_path + "Ninja/"
    Ghidra_path = dir_path + "Ghidra/"
    Tady_path = dir_path + "Tady/"
    Disa_path = dir_path + "Disa/"
    Final_dir = dir_path + "Final_Compare/"
    output_dir = dir_path + "Final_Range/"

    for IDA_file in os.listdir(IDA_path):

        # if "ClipUp.exe" not in IDA_file:
        #     continue

        IDA_filename = os.path.join(IDA_path, IDA_file)
        print(IDA_filename)

        Objdump_file = "obj" + IDA_file[3:]
        Objdump_filename = os.path.join(Objdump_path, Objdump_file)
        print(Objdump_filename)
        if not os.path.exists(Objdump_filename):
            print(f"error: {Objdump_filename} does not exists")
            continue

        Ninja_file = "Binary_Ninja" + IDA_file[3:]
        Ninja_filename = os.path.join(Ninja_path, Ninja_file)
        print(Ninja_filename)
        if not os.path.exists(Ninja_filename):
            print(f"error:  {Ninja_filename} does not exists")
            continue
        
        Ghidra_file = "Ghidra" + IDA_file[3:]
        Ghidra_filename = os.path.join(Ghidra_path, Ghidra_file)
        print(Ghidra_filename)
        if not os.path.exists(Ghidra_filename):
            print(f"error:  {Ghidra_filename} does not exists")
            continue
        
        Tady_file = "Tady" + IDA_file[3:]
        Tady_filename = os.path.join(Tady_path, Tady_file)
        print(Tady_filename)
        if not os.path.exists(Tady_filename):
            print(f"error:  {Tady_filename} does not exists")
            continue

        Disa_file = "Disa" + IDA_file[3:]
        Disa_filename = os.path.join(Disa_path, Disa_file)
        print(Disa_filename)
        if not os.path.exists(Disa_filename):
            print(f"error:  {Disa_filename} does not exists")
            continue
    
        FinalCompare_file = Final_dir + IDA_file[4: ]
        # FinalCompare_file = Final_dir + IDA_file[4 : 7] + ".txt"
        print(FinalCompare_file)
        if not os.path.exists(FinalCompare_file):
            print(f"error:  {FinalCompare_file} does not exists")
            continue
        
        if not os.path.exists(output_dir):
            os.mkdir(output_dir)
            print(f"创建了单层文件夹: {output_dir}")

        output_file = output_dir + "Range_" + IDA_file[4: ]
        # output_file = output_dir + "Range_" + IDA_file[4 : 7] + ".txt"
        print(output_file)

        compare_in_range(IDA_filename, Objdump_filename, Ninja_filename, Ghidra_filename, Tady_filename, Disa_filename, FinalCompare_file, output_file)

if __name__ == "__main__":
    main()
