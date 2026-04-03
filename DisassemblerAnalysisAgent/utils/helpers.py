"""
Utility helper functions
"""
import re
from typing import Dict, List, Optional, Tuple, Any
from pathlib import Path


def parse_range_line(line: str) -> Optional[Dict[str, Any]]:
    """
    Parse a line from Final_Range or Final_Range_agent file

    Format examples:
    ##14000147c-14000149e                    (section header, skip)
    #14000147c-14000149a IDA==Disa==Tady (IDA==Ninja==Objdump)!=(Ghidra)
    #14000147c-14000149e (Ghidra==IDA==Ninja)!=(Disa==Objdump)!=Tady

    The agreement string means:
    - IDA==Disa==Tady: These three agree
    - (IDA==Ninja==Objdump)!=(Ghidra): IDA, Ninja, Objdump agree, but Ghidra differs
    - (Ghidra==IDA==Ninja)!=(Disa==Objdump)!=Tady: Three groups with disagreements

    Returns:
        Dict with address, groups, agreements, comment
    """
    line = line.strip()
    if not line or not line.startswith('#'):
        return None

    # Remove leading #
    line = line[1:].strip()

    # Parse address range
    addr_pattern = r'^([0-9a-fA-F]+)(?:-([0-9a-fA-F]+))?\s*'
    addr_match = re.match(addr_pattern, line)
    if not addr_match:
        return None

    start_addr = addr_match.group(1)
    end_addr = addr_match.group(2)
    remaining = line[addr_match.end():].strip()

    # Parse disagreement patterns
    # Support both old format: (group1)!= (group2)
    # And new format: (group1)!=(group2)!=group3
    paren_disagreements = []
    agreements = []

    # Find all parenthesized groups and their relations
    # Pattern: (content)!= or (content)==
    paren_pattern = r'\(([^)]+)\)'
    paren_matches = list(re.finditer(paren_pattern, remaining))

    # Track which parts of the string are covered by parentheses
    covered_ranges = [(m.start(), m.end()) for m in paren_matches]

    # Process disagreements between parenthesized groups
    for i, match in enumerate(paren_matches):
        left_group = match.group(1).split('==')

        # Check what comes after this parenthesis
        after_paren = remaining[match.end():].lstrip()

        if after_paren.startswith('!='):
            # Find the next group (either parenthesized or standalone)
            next_match = paren_matches[i + 1] if i + 1 < len(paren_matches) else None

            if next_match and remaining[match.end():next_match.start()].strip().startswith('!='):
                # Next parenthesized group is in disagreement
                right_group = next_match.group(1).split('==')
                paren_disagreements.append((left_group, right_group))
            else:
                # Standalone disassembler names after !=
                until_next = remaining[match.end() + 2:].lstrip()
                # Extract disassembler names (split by != if multiple)
                parts = re.split(r'!=', until_next)
                for part in parts:
                    part = part.strip()
                    if part and not part.startswith('('):
                        # This is a standalone disassembler or group
                        right_group = part.split('==')
                        if right_group and right_group[0]:
                            paren_disagreements.append((left_group, right_group))
                        break

    # Remove all parenthesized patterns and disagreement patterns for remaining analysis
    remaining_clean = re.sub(paren_pattern, ' ', remaining).strip()
    remaining_clean = re.sub(r'!=', ' ', remaining_clean).strip()

    # Parse remaining agreements (e.g., "IDA==Disa==Tady")
    if remaining_clean:
        # Split by spaces and process each part
        parts = remaining_clean.split()
        for part in parts:
            if '==' in part:
                eq_parts = part.split('==')
                if eq_parts:
                    agreements.append(eq_parts)

    return {
        'start_addr': start_addr,
        'end_addr': end_addr,
        'agreements': agreements,
        'disagreements': paren_disagreements,
        'raw': line
    }


def parse_compare_file(filepath: Path) -> List[Dict]:
    """
    Parse a Final_Compare file

    Returns list of comparison entries
    """
    entries = []
    current_entry = None

    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()

    # Split by #address pattern
    blocks = re.split(r'\n(?=#)', content)

    for block in blocks:
        block = block.strip()
        if not block:
            continue

        lines = block.split('\n')
        header_line = lines[0]

        # Parse header: #address-range (IDA==Tady)!=(Disa) ...
        header_info = parse_range_line(header_line)
        if header_info is None:
            continue

        entry = {
            'header': header_info,
            'disassemblers': {}
        }

        # Parse disassembler outputs
        current_disasm = None
        current_output = []

        for line in lines[1:]:
            # Check for @Disassembler: pattern
            disasm_match = re.match(r'@(\w+):', line)
            if disasm_match:
                if current_disasm and current_output:
                    entry['disassemblers'][current_disasm] = '\n'.join(current_output)
                current_disasm = disasm_match.group(1)
                current_output = []
            elif current_disasm:
                current_output.append(line)

        # Save last disassembler output
        if current_disasm and current_output:
            entry['disassemblers'][current_disasm] = '\n'.join(current_output)

        entries.append(entry)

    return entries


def parse_statistic_file(filepath: Path) -> Dict[str, float]:
    """
    Parse a Final_Statistic file

    Returns dict of metric_name -> value
    """
    stats = {}

    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if '=' in line:
                # Parse lines like "obj_Ghi_rate = 56.0265%"
                match = re.match(r'(\w+)\s*=\s*([\d.]+)%?', line)
                if match:
                    stats[match.group(1)] = float(match.group(2))

    return stats


def extract_instruction_bytes(hex_string: str) -> List[int]:
    """Extract instruction bytes from hex string"""
    if not hex_string or hex_string == '(bad)':
        return []
    return [int(hex_string[i:i+2], 16) for i in range(0, len(hex_string), 2)]


def categorize_disagreement(entry: Dict) -> str:
    """
    Categorize the type of disagreement

    Returns category string
    """
    header = entry.get('header', {})
    disagreements = header.get('disagreements', [])
    agreements = header.get('agreements', [])

    # Flatten all mentioned disassemblers
    all_disassemblers = set()
    for agr in agreements:
        all_disassemblers.update(agr)
    for left, right in disagreements:
        all_disassemblers.update(left)
        all_disassemblers.update(right)

    # Check for specific patterns
    disasm_names = set(header.get('raw', '').upper())

    if disagreements:
        # Check if it's ML-based (Tady/Disa) vs traditional
        ml_disassemblers = {'Tady', 'Disa'}
        traditional = {'IDA', 'Objdump', 'Ghidra', 'BinaryNinja'}

        for left, right in disagreements:
            left_set = set(left)
            right_set = set(right)

            if left_set.issubset(ml_disassemblers) and right_set.issubset(traditional):
                return "ml_vs_traditional"
            if right_set.issubset(ml_disassemblers) and left_set.issubset(traditional):
                return "ml_vs_traditional"

            # Check for single disassembler disagreement
            if len(left_set) == 1 or len(right_set) == 1:
                return "single_outlier"

        return "multi_way_disagreement"

    return "full_agreement"


def get_disagreement_categories(entries: List[Dict]) -> Dict[str, List[Dict]]:
    """Categorize entries by disagreement type"""
    categories = {
        "full_agreement": [],
        "ml_vs_traditional": [],
        "single_outlier": [],
        "multi_way_disagreement": [],
        "other": []
    }

    for entry in entries:
        cat = categorize_disagreement(entry)
        if cat in categories:
            categories[cat].append(entry)
        else:
            categories["other"].append(entry)

    return categories
