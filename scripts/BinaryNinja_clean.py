import re
import chardet
from pathlib import Path
import os

def clean_binaryninja(input_path, output_path):
    addr_optnum = {}
    addr_optcode = {}
    seen_addresses = {}
    
    with open(input_path, 'rb') as f:
        raw_data = f.read()
        encoding = chardet.detect(raw_data)['encoding'] or 'utf-8'
        
        lines = raw_data.decode(encoding).splitlines()
        
        for line in lines:
            if "{ Does not return }" in line:
                continue

            print(line.strip()[0])

            if line.strip() and line[0].isdigit():
                print(line)
                parts = line.split(maxsplit=1)
                if len(parts) >= 2:
                    addr = parts[0].lstrip("0").lower() or '0'
                    remaining = parts[1].strip()
                    
                    if remaining:
                        hex_pattern = r'^([0-9a-f]{2}(?:\s*[0-9a-f]{2})*)(?:\s+)(.+)$'
                        opcode_match = re.match(hex_pattern, remaining)
                        
                        instruction_keywords = ['mov', 'push', 'pop', 'call', 'jmp', 'je', 'jne', 
                                              'add', 'sub', 'xor', 'and', 'or', 'test', 'cmp', 
                                              'lea', 'ret', 'inc', 'dec', 'imul', 'div', 'shl', 
                                              'shr', 'nop', 'int', 'jl', 'jg', 'jle', 'jge']
                        
                        if opcode_match:
                            opcode_part = opcode_match.group(1).strip()
                            opcode = re.sub(r'\s+', '', opcode_part).lower()
                            instruction = opcode_match.group(2).strip()
                            
                            is_misidentified = False
                            for keyword in instruction_keywords:
                                if opcode.endswith(keyword):
                                    is_misidentified = True
                                    break
                            
                            if is_misidentified:
                                clean_opcode = ""
                                remaining_instr = instruction
                                
                                if len(opcode) % 2 == 0:
                                    clean_opcode = opcode
                                else:
                                    clean_opcode = opcode[:-1]
                                    remaining_instr = opcode[-1] + " " + instruction
                            else:
                                clean_opcode = opcode
                                remaining_instr = instruction
                            
                            if remaining_instr.startswith('call'):
                                addr_optnum[addr] = clean_opcode
                                addr_optcode[addr] = remaining_instr
                            else:
                                parts = re.split(r'\s{2,}', remaining_instr, 1)
                                instr_part = parts[0] if parts else ""
                                comment_part = parts[1] if len(parts) > 1 else ""
                                
                                identifier_match = re.search(r'(byte_[0-9A-Fa-f]+|sub_[0-9A-Fa-f]+|loc_[0-9A-Fa-f]+)', instr_part)
                                if identifier_match:
                                    identifier = identifier_match.group(1)
                                    instr_part = re.sub(r'(byte_[0-9A-Fa-f]+|sub_[0-9A-Fa-f]+|loc_[0-9A-Fa-f]+)', '', instr_part).strip()
                                    comment_part = f"{identifier} {comment_part}".strip()
                                
                                addr_optnum[addr] = clean_opcode
                                addr_optcode[addr] = f"{instr_part} {comment_part}".strip()
                        else:
                            addr_optnum[addr] = ""
                            addr_optcode[addr] = remaining
    
    processed = []
    for addr in sorted(addr_optnum.keys(), key=lambda x: int(x, 16)):
        line = f"{addr}: {addr_optnum[addr]}  {addr_optcode.get(addr, '')}".strip()
        processed.append(line)
    
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(processed))

def atomu_clean_binaryninja(input_path, output_path):

    processed = []

    with open(input_path, 'r') as f:
        
        lines = f.readlines()

        # raw_data = f.read()
        # encoding = chardet.detect(raw_data)['encoding'] or 'utf-8'
        # lines = raw_data.decode(encoding).splitlines()
        
        for line in lines:
            
            line = line.strip()
            if '//' in line or '{ Does not return }' in line:
                continue
            
            if line.split(':', 1)[0]:
                pattern = r'^([0-9a-fA-F]+:)\s+((?:[0-9a-fA-F]{2}\s*)+)\s+(.*)$'
                match = re.match(pattern, line.strip())

                if match:
                    address = match.group(1).strip()
                    machine_code = match.group(2).strip().replace(' ', '')
                    instruction = match.group(3).strip()

                line = address + ' ' + machine_code + '  ' + instruction
                processed.append(line)
    
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(processed))

def main():

    raw_data_dir = "../WildDataset/raw_data/Ninja/"
    output_dir = "../WildDataset/Ninja/"

    if not os.path.exists(raw_data_dir):
        print(f"error: {raw_data_dir} not exist!")
        return
    
    if not os.path.exists(output_dir):
        os.mkdir(output_dir)
        print(f"create folder: {output_dir}")
    
    for item in os.listdir(raw_data_dir):
        input_path = os.path.join(raw_data_dir, item)
        print(input_path)
        if not os.path.exists(input_path):
            print(f"error: {input_path} not exist")
            return
    
        output_path = os.path.join(output_dir, item[2:])
        print(output_path)
        print("-----------------")

        atomu_clean_binaryninja(input_path, output_path)

if __name__ == "__main__":

    main()
