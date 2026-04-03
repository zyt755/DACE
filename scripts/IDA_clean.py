import re
import chardet
from pathlib import Path
import os


def process_disassembly(input_file):
    addr_pattern = re.compile(
        r'^\.text:(?P<addr>[0-9A-F]{8,16})'
        r'(?:\s+(?P<opcode>(?:[0-9A-F]{2}\s+)+))?'
    )

    opt_num_dict = {}
    opt_code_dict = {}

    with open(input_file, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line.startswith('.text:'):
                continue

            match = addr_pattern.match(line)
            if not match:
                continue

            raw_addr = match.group('addr').lstrip('0').lower() or '0'
            opcode_part = match.group('opcode') or ""

            cleaned_opcode = re.sub(r'\s+', '', opcode_part).lower()

            comment_start = match.end()
            code_comment = line[comment_start:].strip()

            opt_num_dict[raw_addr] = cleaned_opcode
            opt_code_dict[raw_addr] = code_comment

    return opt_num_dict, opt_code_dict

def extract_section_numbers(input_str):

    pattern = r'\((0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\)'
    
    match = re.search(pattern, input_str)
    
    if match:
        num1 = match.group(1)
        num2 = match.group(2)
        return num1, num2
    else:
        return None, None

def extract_section_numbers_as_int(input_str):
    hex1, hex2 = extract_section_numbers(input_str)
    if hex1 and hex2:
        try:
            int1 = int(hex1, 16)
            int2 = int(hex2, 16)
            return int1, int2
        except ValueError:
            return None, None
    return None, None

def clean_disassembly(input_path, output_path):
    addr_optnum = {}
    addr_optcode = {}
    addr_lines = {}
    current_addr = None

    addr_pattern = re.compile(
        r'^\.text:(?P<addr>[0-9A-Fa-f]+)\s*'
    )

    with open(input_path, 'rb') as f:
        raw_data = f.read()
        encoding = chardet.detect(raw_data)['encoding'] or 'utf-8'

        all_lines_by_addr = {}
        
        int_start = 0
        int_end = 0

        for line in raw_data.decode(encoding).splitlines():
            original_line = line
            line = line.split(';', 1)[0]
            
            if "{ Does not return }" in line:
                continue

            if '?' in line and 'call' not in line:
                continue
                
            if '; Section: .text' in original_line:
                int_start, int_end = extract_section_numbers_as_int(original_line)

            if line.split(':', 1)[0] and int(line.split(':', 1)[0], 16) >= int_start and int(line.split(':', 1)[0], 16) < int_end:
                line = '.text:' + line.replace(':', '')
                print(line)

            if addr_match := addr_pattern.match(line):
                print(line)
                raw_addr = addr_match.group('addr')
                clean_addr = raw_addr.lstrip('0').lower() or '0'
                
                if clean_addr not in all_lines_by_addr:
                    all_lines_by_addr[clean_addr] = []
                all_lines_by_addr[clean_addr].append(original_line)
        
        for addr, lines in all_lines_by_addr.items():
            opcode_line = None
            
            for line in lines:
                if addr_match := addr_pattern.match(line):
                    remaining = line[addr_match.end():].strip()
                    if re.search(r'^\s*([0-9A-F]{2}\s+)+', remaining):
                        opcode_line = line
                        break
            
            if opcode_line is None:
                for line in lines:
                    if addr_match := addr_pattern.match(line):
                        remaining = line[addr_match.end():].strip()
                        if re.search(r'\b(push|pop|mov|call|jmp|ret|add|sub|xor|and|or|inc|dec|cmp|nop)\b', remaining, re.IGNORECASE):
                            opcode_line = line
                            break

            if opcode_line is None:
                for line in lines:
                    if addr_match := addr_pattern.match(line):
                        remaining = line[addr_match.end():].strip()
                        if re.match(r'^\s*(?:db|dw|dd|dq|dt|do|dy|align)\s+', remaining, re.IGNORECASE):
                            opcode_line = line
                            break
            
            if opcode_line is None and lines:
                opcode_line = lines[0]

            if opcode_line:
                line = opcode_line.split(';', 1)[0]
                
                if addr_match := addr_pattern.match(line):
                    remaining = line[addr_match.end():].strip()
                    
                    label_match = re.search(r'^\s*([A-Za-z0-9_]+):\s*', remaining)
                    if label_match:
                        label = label_match.group(1)
                        remaining = re.sub(r'^\s*[A-Za-z0-9_]+:\s*', '', remaining)
                    
                    if remaining and not remaining.startswith('sub_') and not remaining.startswith('loc_') and not remaining.startswith('byte_'):
                        cc_plus_index = remaining.upper().find("CC+")
                        if cc_plus_index != -1:

                            opcode_part = remaining[:cc_plus_index + 2]
                            comment_part = remaining[cc_plus_index + 3:].strip()

                            clean_opcode = re.sub(r'\s+', '', opcode_part).lower()

                            addr_optnum[addr] = clean_opcode
                            addr_optcode[addr] = comment_part
                        
                        elif re.match(r'^\s*(?:db|dw|dd|dq|dt|do|dy|align)\s+', remaining, re.IGNORECASE):
                            
                            data_def_match = re.match(r'^\s*(?:db|dw|dd|dq|dt|do|dy|align)\s+(?P<data_def>.*?)$', remaining, re.IGNORECASE)
                            data_def = data_def_match.group('data_def').strip() if data_def_match else remaining
                            
                            
                            if 'dup(' in data_def.lower() and ')' in data_def:
                                try:
                                    count_str, value_str = re.search(r'(\w+h?)\s+dup\(([0-9A-Fa-f]+h?)\)', data_def).groups()
                                    count = int(count_str.rstrip('h'), 16) if count_str.lower().endswith('h') else int(count_str)
                                    value = value_str.rstrip('h')
                                    if value.lower().endswith('h'):
                                        value = value[:-1]
                                    clean_opcode = value.lower() * count
                                except (ValueError, AttributeError):
                                    clean_opcode = "cc" * 20
                            elif 'align' in data_def.lower():
                                clean_opcode = "cc" * 8
                            else:
                                clean_opcode = "cc"
                            
                            addr_optnum[addr] = clean_opcode
                            addr_optcode[addr] = data_def
                        

                        else:
                            parts = re.split(r'\s{2,}', remaining, 1)
                            opcode_part = parts[0] if parts else ""
                            comment_part = parts[1] if len(parts) > 1 else ""
                            
                            identifier_match = re.search(r'(byte_[0-9A-Fa-f]+|sub_[0-9A-Fa-f]+|loc_[0-9A-Fa-f]+)', opcode_part)
                            if identifier_match:
                                identifier = identifier_match.group(1)
                                opcode_part = re.sub(r'(byte_[0-9A-Fa-f]+|sub_[0-9A-Fa-f]+|loc_[0-9A-Fa-f]+)', '', opcode_part).strip()
                                comment_part = f"{identifier} {comment_part}".strip()
                            
                            clean_opcode = re.sub(r'\s+', '', opcode_part).lower()
                            
                            addr_optnum[addr] = clean_opcode
                            addr_optcode[addr] = comment_part


    processed = []
    for addr in sorted(addr_optnum.keys(), key=lambda x: int(x, 16)):
        
        line = f"{addr}: {addr_optnum[addr]}  {addr_optcode.get(addr, '')}".strip()
        processed.append(line)

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(processed))


def atomu_clean_disassembly(input_path, output_path):

    addr_optnum = {}
    addr_optcode = {}

    addr_pattern = re.compile(
        r'^\.text:(?P<addr>[0-9A-Fa-f]+)\s*'
    )
    

    with open(input_path, 'rb') as f:
        raw_data = f.read()
        encoding = chardet.detect(raw_data)['encoding'] or 'utf-8'
        processed = []
        
        int_start = 0
        int_end = 0

        for line in raw_data.decode(encoding).splitlines():
            
            original_line = line
            line = line.split(';', 1)[0]
            
            if "{ Does not return }" in line:
                continue

            if '?' in line and 'call' not in line:
                continue
                
            if '; Section: .text' in original_line:
                int_start, int_end = extract_section_numbers_as_int(original_line)

            if line.split(':', 1)[0] and int(line.split(':', 1)[0], 16) >= int_start and int(line.split(':', 1)[0], 16) < int_end and 'align' not in line:

                
                pattern = r'^([0-9a-fA-F]+:)\s{2,}((?:[0-9a-fA-F]{2}\s*)+)\s{2,}(.*)$'
                
                match = re.match(pattern, line.strip())

                if match:
                    address = match.group(1).strip()
                    machine_code = match.group(2).strip().replace(' ', '')
                    instruction = match.group(3).strip()
                else:
                    pattern = r'^([0-9a-fA-F]+:)\s+((?:[0-9a-fA-F]{2}\s*)+)\s+(.*)$'
                    match = re.match(pattern, line.strip())
                    address = match.group(1).strip()
                    machine_code = match.group(2).strip().replace(' ', '')
                    instruction = match.group(3).strip()

                    if machine_code[-4 : -2] == "cc":
                        instruction = machine_code[-2 : ] + instruction
                        machine_code = machine_code[ : -2]

                line = address + ' ' + machine_code + '  ' + instruction
                processed.append(line)

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(processed))

def main():

    raw_data_dir = "../WildDataset/raw_data/IDA/"
    output_dir = "../WildDataset/IDA/"

    if not os.path.exists(raw_data_dir):
        return
    
    if not os.path.exists(output_dir):
        os.mkdir(output_dir)
    
    for item in os.listdir(raw_data_dir):
        input_path = os.path.join(raw_data_dir, item)
        print(input_path)

        # if "ClipUp.exe" not in item:
        #     continue

        if not os.path.exists(input_path):
            return
    
        output_path = os.path.join(output_dir, item[2:])
        print(output_path)
        print("-----------------")

        atomu_clean_disassembly(input_path, output_path)

if __name__ == "__main__":
    main()
    # clean_disassembly(
    #     "Raw_Data/R_IDA_999.txt",
    #     "IDA/IDA_999.txt"
    # )
