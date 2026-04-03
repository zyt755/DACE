import re
import chardet
import os
import argparse
from pathlib import Path

def process_file(input_file, output_file, address_offset=0x100000):
    
    with open(input_file, "rb") as file:
        result = chardet.detect(file.read())
        encoding = result['encoding']

    with open(input_file, 'r', encoding=encoding) as file:
        document = file.read()

    address_operand_pattern = re.compile(
        r'^\s*([0-9a-f]+)\s+((?:[0-9a-f]{2}\s+)+)(\S.*)$',
        re.MULTILINE
    )

    with open(output_file, 'w', encoding='utf-8') as output_file:
        lines = document.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i].rstrip()
            if address_operand_pattern.match(line):
                match = address_operand_pattern.match(line)
                address_hex = match.group(1)

                try:
                    address_int = int(address_hex, 16)

                    if address_int >= address_offset:
                        address_int -= address_offset
                    address = f"{address_int:x}"
                except ValueError:

                    address = address_hex
                
                operands = match.group(2).replace(" ", "")
                instruction = match.group(3).strip()

                j = i + 1
                while j < len(lines):
                    next_line = lines[j].rstrip()

                    if '=' in next_line:
                        parts = next_line.split('=', 1)
                        operand_part = parts[0].strip()
                        comment_part = '=' + parts[1].strip()
                    else:
                        operand_part = next_line.strip()
                        comment_part = None

                    if re.fullmatch(r'^([0-9a-f]{2}\s+)*[0-9a-f]{2}$', operand_part):

                        next_operands = operand_part.replace(" ", "")
                        operands += next_operands

                        if comment_part:
                            instruction += ' ; ' + comment_part
                        j += 1
                    else:
                        break
                i = j
                output_line = f"{address}: {operands} {instruction}\n"
                output_file.write(output_line)
            else:
                i += 1

def atomu_clean_ghidra(input_path, output_path):

    processed = []
    Ghidra_offset_firstInst = True
    Ghidra_offset_switch = False
    Ghidra_offset_threshold = int("0x400000", 16)
    Ghidra_offset_value = int("0x100000", 16)
    
    with open(input_path, 'r') as f:
        
        lines = f.readlines()
        
        for line in lines:
            
            line = line.strip()
            if '//' in line or '{ Does not return }' in line:
                continue
            
            if line.split(':', 1)[0]:
                pattern = r'^([0-9a-fA-F]+:)\s+((?:[0-9a-fA-F]{2}\s*)+)\s+(.*)$'
                match = re.match(pattern, line.strip())

                if match:
                    address = match.group(1).strip().lstrip('0')

                    address_int = int(address[:-1], 16)
                    if Ghidra_offset_firstInst:
                        Ghidra_offset_firstInst = False
                        if address_int < Ghidra_offset_threshold:
                            Ghidra_offset_switch = True
                    if Ghidra_offset_switch:
                        address = hex(address_int - Ghidra_offset_value)
                        address = address[2:] + ":"

                    machine_code = match.group(2).strip().replace(' ', '')
                    instruction = match.group(3).strip()

                line = address + ' ' + machine_code + '  ' + instruction
                processed.append(line)
    
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(processed))

def main():

    raw_data_dir = "../WildDataset/raw_data/Ghidra/"
    output_dir = "../WildDataset/Ghidra/"

    if not os.path.exists(raw_data_dir):
        return
    
    if not os.path.exists(output_dir):
        os.mkdir(output_dir)
    
    for item in os.listdir(raw_data_dir):
        input_path = os.path.join(raw_data_dir, item)

        # if item != "R_Ghidra_libv8.so.txt":
        #     continue

        print(input_path)
        if not os.path.exists(input_path):
            return
    
        output_path = os.path.join(output_dir, item[2:])
        print(output_path)
        print("-----------------")

        atomu_clean_ghidra(input_path, output_path)

if __name__ == "__main__":

    main()
    
    # args = parser.parse_args()
    
    # input_file = args.input_file
    
    # output_file = args.output_file
    
    # os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    # process_file(input_file, output_file, args.offset)
    # print(f"处理完成: {input_file} -> {output_file}")
