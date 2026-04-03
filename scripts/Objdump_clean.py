import re
import chardet
from pathlib import Path
import os

address_opcode_pattern = re.compile(r'^([0-9a-fA-F]+:\s*[0-9a-fA-F]+)\s*$')

operand_pattern = re.compile(r'(:\t|\s{2,})([0-9a-fA-F]{2}( [0-9a-fA-F]{2})+)')

def replace_operand(match):

    return match.group(0).replace(' ', '')

def original_clean(input_file, output_file):


    with open(input_file, 'r') as file:
        lines = file.readlines()


    modified_lines = []
    previous_line = None

    for line in lines:

        modified_line = operand_pattern.sub(replace_operand, line)


        if address_opcode_pattern.match(modified_line.strip()):

            if previous_line is not None:
                current_opcode = modified_line.strip().split(':', 1)[-1].strip()
                
                previous_parts = previous_line.split(maxsplit=2)
                if len(previous_parts) >= 2:
                    previous_address, previous_opcode = previous_parts[0], previous_parts[1]
                    
                    previous_opcode += current_opcode
                    
                    if len(previous_parts) == 3:
                        previous_instruction = previous_parts[2]
                        previous_line = f"{previous_address} {previous_opcode} {previous_instruction}\n"
                    else:
                        previous_line = f"{previous_address} {previous_opcode}\n"
            continue
        else:
            
            if previous_line is not None:
                modified_lines.append(previous_line)
            previous_line = modified_line


    if previous_line is not None:
        modified_lines.append(previous_line)


    with open(output_file, 'w') as file:
        file.writelines(modified_lines)



def clean_data(input_file, output_file):


    with open(input_file, 'rb') as f:
        raw_data = f.read()
        encoding = chardet.detect(raw_data)['encoding'] or 'utf-8'
        processed = []
        isSectionText = False
        
        pattern = r'^00000000'


        for line in raw_data.decode(encoding).splitlines():

            if 'Disassembly of section .text' in line:
                isSectionText = True
                continue
            elif isSectionText and 'Disassembly of section' in line:
                break

            if isSectionText:
                if re.match(pattern, line):
                    continue
                processed.append(line)

        Path(output_file).parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write('\n'.join(processed))

def main():

    raw_data_dir = "../WildDataset/raw_data/Objdump/"
    output_dir = "../WildDataset/Objdump/"

    if not os.path.exists(raw_data_dir):
        return
    
    if not os.path.exists(output_dir):
        os.mkdir(output_dir)
    
    for item in os.listdir(raw_data_dir):
        input_path = os.path.join(raw_data_dir, item)
        print(input_path)
        if not os.path.exists(input_path):
            return
    
        output_path = os.path.join(output_dir, item[2:])
        print(output_path)
        print("-----------------")

        clean_data(input_path, output_path)
        original_clean(output_path, output_path)

if __name__ == "__main__":
    main()
