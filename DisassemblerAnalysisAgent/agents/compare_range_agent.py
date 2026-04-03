"""
Compare Range Agent

Integrates the functionality of Compare_TXT_0.py and Compare_Range_0.py
Performs pairwise differential analysis of 6 disassemblers and generates
unified relation descriptions that group all disassemblers together.

Output is saved to Final_Range_agent folder in the dataset directory.
"""
import re
import os
import time
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple, Set
from collections import defaultdict
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.base_agent import BaseAgent, AgentResult
from config import AnalysisConfig, DEFAULT_DATASET_PATHS


@dataclass
class CompareRangeResult:
    """Result for a single compare range analysis"""
    file_name: str
    compare_file: Path  # Intermediate comparison result
    range_file: Path    # Final range整合 result
    total_addresses: int
    total_ranges: int
    special_ranges: int
    execution_time: float


class CompareRangeAgent(BaseAgent):
    """
    Agent for integrated comparison and range analysis of 6 disassemblers

    This agent combines the functionality of:
    - Compare_TXT_0.py: Pairwise differential analysis
    - Compare_Range_0.py: Range integration and relation generation

    Key improvement: Generates unified relation descriptions that group
    all 6 disassemblers (IDA, Disa, Tady, Objdump, Ghidra, BinaryNinja)
    together using union-find algorithm, instead of splitting them into
    two separate groups.
    """

    def __init__(self, config: Optional[Dict] = None):
        super().__init__("CompareRangeAgent", config)
        self.config = AnalysisConfig()
        self.results: List[CompareRangeResult] = []

    # ==================== Utility Functions ====================

    @staticmethod
    def is_hex_in_brackets(s: str) -> bool:
        """Check if string is in [0x00] format"""
        return re.match(r'^\[0x[0-9a-fA-F]+\]$', s) is not None

    @staticmethod
    def is_zero_padded_match(a: str, b: str) -> bool:
        """Check if two hex strings are zero-padding matched"""
        a, b = a.lower(), b.lower()
        if a == b:
            return True
        shorter, longer = sorted([a, b], key=len)
        if not longer.startswith(shorter):
            return False
        padding = longer[len(shorter):]
        return (len(padding) >= 2 and all(c == '0' for c in padding)) or \
               (len(padding) >= 2 and all(c == 'c' for c in padding))

    @staticmethod
    def is_in_padded_match(a: str, b: str) -> bool:
        """Check if one string is contained in another"""
        a, b = a.lower(), b.lower()
        if a == b:
            return True
        shorter, longer = sorted([a, b], key=len)
        return shorter in longer

    @staticmethod
    def is_padding_bytes(s: str) -> bool:
        """Check if string contains only padding bytes (cc)"""
        s = s.lower()
        s = ''.join(c for c in s if c.isalnum())
        return s and all(c == 'c' for c in s)

    @staticmethod
    def read_file(filename: str) -> Tuple[Dict, Dict]:
        """Read disassembly file, extract addresses and instructions"""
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

    @staticmethod
    def read_tady_file(filename: str) -> Set[str]:
        """Read Tady/Disa file containing address list"""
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

    @staticmethod
    def find_special_ranges(ghidra_opt_codes: Dict, binary_opt_nums: Dict) -> List[Tuple[int, int]]:
        """Find special address ranges"""
        ghidra_addresses = set()
        for addr in ghidra_opt_codes:
            opt_code = ghidra_opt_codes.get(addr, "")
            has_uint = opt_code.strip().startswith('uint')
            has_brackets = CompareRangeAgent.is_hex_in_brackets(binary_opt_nums.get(addr, ""))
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

    # ==================== Step 1: Pairwise Comparison ====================

    def _compare_files_step1(self, obj: str, Ghidra: str, binary: str,
                             IDA: str, Tady: str, Disa: str,
                             output_file: str) -> int:
        """
        Step 1: Perform pairwise differential analysis of 6 disassemblers

        Returns the number of records processed
        """
        print(f"开始处理文件...")

        # Read all files
        print(f"读取 Objdump 文件...")
        obj_opt_nums, obj_opt_codes = self.read_file(obj)
        print(f"读取 Ghidra 文件...")
        Ghidra_opt_nums, Ghidra_opt_codes = self.read_file(Ghidra)
        print(f"读取 BinaryNinja 文件...")
        binary_opt_nums, binary_opt_codes = self.read_file(binary)
        print(f"读取 IDA 文件...")
        IDA_opt_nums, IDA_opt_codes = self.read_file(IDA)
        print(f"读取 Tady 地址集合...")
        Tady_addresses = self.read_tady_file(Tady)
        print(f"读取 Disa 地址集合...")
        disa_addresses = self.read_tady_file(Disa)

        # Pre-compute special ranges
        print(f"计算特殊地址范围...")
        special_ranges = self.find_special_ranges(Ghidra_opt_codes, binary_opt_nums)
        special_addrs = set()
        for start, end in special_ranges:
            for addr in range(start, end + 1):
                special_addrs.add(addr)

        # Determine overall address range
        print(f"确定地址范围...")
        all_addresses = set()
        all_addresses.update(obj_opt_nums.keys())
        all_addresses.update(IDA_opt_nums.keys())
        all_addresses.update(Tady_addresses)
        all_addresses.update(disa_addresses)

        if not all_addresses:
            print("没有找到有效地址，退出处理")
            return 0

        all_addr_ints = {int(addr, 16) for addr in all_addresses}

        # Pre-compute address presence
        addr_in_obj = {int(addr, 16) for addr in obj_opt_nums}
        addr_in_ghidra = {int(addr, 16) for addr in Ghidra_opt_nums}
        addr_in_binary = {int(addr, 16) for addr in binary_opt_nums}
        addr_in_ida = {int(addr, 16) for addr in IDA_opt_nums}
        addr_in_tady = {int(addr, 16) for addr in Tady_addresses}
        addr_in_disa = {int(addr, 16) for addr in disa_addresses}

        print(f"开始比较文件内容...")
        results = []

        for current_addr in sorted(all_addr_ints):
            hex_addr = format(current_addr, 'x').lower()

            # Get machine codes from each file
            IDA_num = IDA_opt_nums.get(hex_addr, "cc")
            obj_num = obj_opt_nums.get(hex_addr, "cc")
            ghidra_num = Ghidra_opt_nums.get(hex_addr, "cc")
            binary_num = binary_opt_nums.get(hex_addr, "cc")

            # Determine Tady/Disa existence matches (vs IDA)
            Tady_exists = "Yes" if (current_addr in addr_in_tady and current_addr in addr_in_ida) else "No"
            Tady_match = Tady_exists

            Disa_exists = "Yes" if (current_addr in addr_in_disa and current_addr in addr_in_ida) else "No"
            Disa_match = Disa_exists

            # Disa-Tady match
            Disa_Tady_match = "Yes" if (current_addr in addr_in_disa and current_addr in addr_in_tady) else "No"

            # Check if all are padding bytes
            all_padding = (
                self.is_padding_bytes(IDA_num) and
                self.is_padding_bytes(obj_num) and
                self.is_padding_bytes(ghidra_num) and
                self.is_padding_bytes(binary_num)
            )

            # Compute pairwise matches for main disassemblers
            obj_ghidra_match = "Yes" if self.is_zero_padded_match(obj_num, ghidra_num) else "No"
            IDA_Obj_match = "Yes" if self.is_zero_padded_match(IDA_num, obj_num) else "No"
            IDA_ghidra_match = "Yes" if self.is_zero_padded_match(IDA_num, ghidra_num) else "No"

            if '…' in binary_num:
                binary_prefix = binary_num.split('…')[0]
                obj_bin_match = "Yes" if self.is_in_padded_match(obj_num, binary_prefix) else "No"
                ghidra_bin_match = "Yes" if self.is_in_padded_match(ghidra_num, binary_prefix) else "No"
                IDA_bin_match = "Yes" if self.is_in_padded_match(IDA_num, binary_prefix) else "No"
                obj_ghidra_match = "Yes" if self.is_in_padded_match(obj_num, ghidra_num) else "No"
                IDA_Obj_match = "Yes" if self.is_in_padded_match(IDA_num, obj_num) else "No"
                IDA_ghidra_match = "Yes" if self.is_in_padded_match(IDA_num, ghidra_num) else "No"
            else:
                obj_bin_match = "Yes" if self.is_zero_padded_match(obj_num, binary_num) else "No"
                ghidra_bin_match = "Yes" if self.is_zero_padded_match(ghidra_num, binary_num) else "No"
                IDA_bin_match = "Yes" if self.is_zero_padded_match(IDA_num, binary_num) else "No"

            # Compute new pairwise matches: Disa/Ghidra/Ninja/Objdump vs Tady/Disa
            # Disa comparisons
            Disa_Obj_match = "Yes" if (current_addr in addr_in_disa and current_addr in addr_in_obj) else "No"
            Disa_ghidra_match = "Yes" if (current_addr in addr_in_disa and current_addr in addr_in_ghidra) else "No"
            Disa_bin_match = "Yes" if (current_addr in addr_in_disa and current_addr in addr_in_binary) else "No"

            # Tady comparisons
            Tady_Obj_match = "Yes" if (current_addr in addr_in_tady and current_addr in addr_in_obj) else "No"
            Tady_ghidra_match = "Yes" if (current_addr in addr_in_tady and current_addr in addr_in_ghidra) else "No"
            Tady_bin_match = "Yes" if (current_addr in addr_in_tady and current_addr in addr_in_binary) else "No"

            # Compute all_match
            all_match = "Yes" if all([
                obj_ghidra_match == "Yes",
                obj_bin_match == "Yes",
                ghidra_bin_match == "Yes",
                Tady_match == "Yes",
                IDA_Obj_match == "Yes",
                Disa_match == "Yes",
                Disa_Tady_match == "Yes"
            ]) else "No"

            # Handle special cases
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
                Disa_Obj_match = "Yes"
                Disa_ghidra_match = "Yes"
                Disa_bin_match = "Yes"
                Tady_Obj_match = "Yes"
                Tady_ghidra_match = "Yes"
                Tady_bin_match = "Yes"
                comment = "Table format"
            elif (ghidra_bin_match == "Yes" and all_match == "No" and
                  hex_addr in IDA_opt_codes and "(bad)" in IDA_opt_codes[hex_addr]):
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
                Disa_Obj_match = "Yes"
                Disa_ghidra_match = "Yes"
                Disa_bin_match = "Yes"
                Tady_Obj_match = "Yes"
                Tady_ghidra_match = "Yes"
                Tady_bin_match = "Yes"
                comment = "Objdump is wrong"
            elif (all_padding and Tady_match == "No" and all_match == "No" and
                  IDA_Obj_match == "Yes" and obj_ghidra_match == "Yes" and
                  obj_bin_match == "Yes" and ghidra_bin_match == "Yes" and
                  IDA_ghidra_match == "Yes" and IDA_bin_match == "Yes"):
                Tady_match = "Yes"
                all_match = "Yes"
                Disa_match = "Yes"
                Disa_Tady_match = "Yes"
                Disa_Obj_match = "Yes"
                Disa_ghidra_match = "Yes"
                Disa_bin_match = "Yes"
                Tady_Obj_match = "Yes"
                Tady_ghidra_match = "Yes"
                Tady_bin_match = "Yes"
                comment = "Padding bytes (cc)"
            elif (hex_addr in obj_opt_nums.keys() and 'nop' in obj_opt_codes.get(hex_addr, "cc") and
                  hex_addr not in Ghidra_opt_nums and hex_addr not in binary_opt_nums and
                  hex_addr not in IDA_opt_nums and current_addr not in addr_in_tady and
                  current_addr not in addr_in_disa):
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
                Disa_Obj_match = "Yes"
                Disa_ghidra_match = "Yes"
                Disa_bin_match = "Yes"
                Tady_Obj_match = "Yes"
                Tady_ghidra_match = "Yes"
                Tady_bin_match = "Yes"
                comment = "Objdump is wrong"

            results.append(
                f"{hex_addr}\t{obj_num}\t{ghidra_num}\t{binary_num}\t{IDA_num}\t"
                f"{all_match}\t{Disa_match}\t{Tady_match}\t{IDA_Obj_match}\t"
                f"{obj_ghidra_match}\t{obj_bin_match}\t{ghidra_bin_match}\t"
                f"{IDA_ghidra_match}\t{IDA_bin_match}\t{Disa_Tady_match}\t"
                f"{Disa_Obj_match}\t{Disa_ghidra_match}\t{Disa_bin_match}\t"
                f"{Tady_Obj_match}\t{Tady_ghidra_match}\t{Tady_bin_match}\t{comment}"
            )

        print(f"写入结果到文件：{output_file}")
        with open(output_file, 'w', encoding='utf-8') as outfile:
            outfile.write(
                "Address\tObj_Opt_nums\tGhidra_Opt_nums\tBinary_Opt_nums\t"
                "IDA_Opt_nums\tAll_Match\tIDA_Disa_Match\tIDA_Tady_Match\t"
                "IDA_Obj_Match\tObj_Ghidra_Match\tObj_Binary_Match\t"
                "Ghidra_Binary_Match\tIDA_Ghidra_Match\tIDA_Binary_Match\t"
                "Disa_Tady_Match\tDisa_Obj_Match\tDisa_Ghidra_Match\tDisa_Ninja_Match\t"
                "Tady_Obj_Match\tTady_Ghidra_Match\tTady_Ninja_Match\tComment\n"
            )
            outfile.write("\n".join(results))

        print(f"处理完成，共处理 {len(results)} 条记录")
        return len(results)

    # ==================== Step 2: Range Integration ====================

    @staticmethod
    def parse_hex_address(addr_str: str) -> int:
        """Convert hex address string to integer"""
        try:
            return int(addr_str, 16)
        except ValueError:
            print(f"警告：无法解析地址：{addr_str}")
            return 0

    @staticmethod
    def generate_comparison_key(row: Dict) -> Tuple:
        """Generate comparison key for identifying addresses with same relation"""
        return (
            row["ida_Disa_match"],
            row["ida_Tady_match"],
            row["ida_obj_match"],
            row["obj_ghidra"],
            row["obj_binary"],
            row["ghidra_binary"],
            row["ida_ghidra_match"],
            row["ida_binary_match"],
            row["Disa_Tady_match"],
            # New pairwise relations
            row["Disa_Obj_match"],
            row["Disa_ghidra_match"],
            row["Disa_binary_match"],
            row["Tady_Obj_match"],
            row["Tady_ghidra_match"],
            row["Tady_binary_match"]
        )

    @staticmethod
    def generate_unified_relation_desc(key: Tuple) -> str:
        """
        Generate unified relation description for all 6 disassemblers

        Uses union-find algorithm to group all disassemblers that are equal,
        with clear grouping notation using parentheses.

        Now uses all 15 pairwise relations for complete coverage.

        Example outputs:
        - "Disa==Ghidra==IDA==Ninja==Objdump==Tady" (all 6 equal)
        - "(Disa==IDA==Tady)!=(Ghidra==Ninja==Objdump)" (3+3 grouping)
        - "(Ghidra==IDA==Ninja==Objdump)!=(Disa==Tady)" (4+2 grouping)
        - "(Disa==Ghidra==IDA==Ninja==Objdump)!=Tady" (5+1 grouping)
        - "(Ghidra==IDA==Ninja)!=Disa!=Objdump!=Tady" (3 equal, 3 different)
        - "(Disa==IDA)!=(Ghidra==Objdump)!=(Ninja==Tady)" (2+2+2 grouping)
        - "Disa!=Ghidra!=IDA!=Ninja!=Objdump!=Tady" (all different)
        """
        (ida_Disa_match, ida_Tady_match, IO_match, og, ob, gb,
         ig_match, ib_match, Disa_Tady_match,
         Disa_Obj_match, Disa_ghidra_match, Disa_bin_match,
         Tady_Obj_match, Tady_ghidra_match, Tady_bin_match) = key

        # Define ALL 15 pairwise relations for complete coverage
        relations = {
            # IDA as hub (5 relations)
            ("IDA", "Disa"): ida_Disa_match,
            ("IDA", "Tady"): ida_Tady_match,
            ("IDA", "Objdump"): IO_match,
            ("IDA", "Ghidra"): ig_match,
            ("IDA", "Ninja"): ib_match,
            # Disa connections (4 new relations)
            ("Disa", "Tady"): Disa_Tady_match,
            ("Disa", "Objdump"): Disa_Obj_match,
            ("Disa", "Ghidra"): Disa_ghidra_match,
            ("Disa", "Ninja"): Disa_bin_match,
            # Tady connections (3 new relations)
            ("Tady", "Objdump"): Tady_Obj_match,
            ("Tady", "Ghidra"): Tady_ghidra_match,
            ("Tady", "Ninja"): Tady_bin_match,
            # Objdump-Ninja-Ghidra triangle (3 existing relations)
            ("Objdump", "Ghidra"): og,
            ("Objdump", "Ninja"): ob,
            ("Ghidra", "Ninja"): gb,
        }

        # Union-Find to group equal disassemblers
        parent = {s: s for s in ["IDA", "Disa", "Tady", "Objdump", "Ghidra", "Ninja"]}

        def find(x):
            if parent[x] != x:
                parent[x] = find(parent[x])
            return parent[x]

        def union(x, y):
            px, py = find(x), find(y)
            if px != py:
                parent[px] = py

        # Merge based on equality relations
        for (a, b), match in relations.items():
            if match:
                union(a, b)

        # Collect groups
        groups = defaultdict(set)
        for software in parent:
            groups[find(software)].add(software)

        # Sort groups by size (descending), then by first element name
        sorted_groups = sorted(groups.values(), key=lambda g: (-len(g), sorted(g)[0]))

        # Build relation description with clear grouping notation
        if len(sorted_groups) == 1:
            # All 6 equal
            relation = "==".join(sorted(sorted_groups[0]))
        else:
            # Build grouped relation with parentheses for clarity
            parts = []
            for group in sorted_groups:
                sorted_group = sorted(group)
                if len(sorted_group) == 1:
                    # Single disassembler - no parentheses needed
                    parts.append(sorted_group[0])
                else:
                    # 2 or more - use parentheses to show grouping
                    parts.append(f"({'=='.join(sorted_group)})")

            # Join with != to show groups are different from each other
            relation = "!=".join(parts)

        return relation

    @staticmethod
    def get_address_content(addr_dict: Any, address: int) -> str:
        """Get content at specified address"""
        if isinstance(addr_dict, set):
            if address in addr_dict:
                return f"{address:x}: <Address>"
            return ""
        if address in addr_dict:
            num, code = addr_dict[address]
            num = num.strip()
            code = code.strip()
            if not num and not code:
                return ""
            return f"{address:x}: {num} {code}".strip()
        return ""

    @staticmethod
    def get_context_data_optimized(addr_dict: Any, start_addr: int, end_addr: int,
                                   context_lines: int = 5) -> List[str]:
        """Get context data around address range"""
        import bisect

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
            content = CompareRangeAgent.get_address_content(addr_dict, addr)
            if content:
                context_contents.append(f"  {content} [left context]")

        for addr in range(start_addr, end_addr + 1):
            if addr in addr_dict:
                content = CompareRangeAgent.get_address_content(addr_dict, addr)
                if content:
                    context_contents.append(f"  {content}")

        for addr in context_after:
            content = CompareRangeAgent.get_address_content(addr_dict, addr)
            if content:
                context_contents.append(f"  {content} [right context]")

        return context_contents

    @staticmethod
    def get_special_range_context(addr_dict: Any, start_addr: int, end_addr: int,
                                  context_lines: int = 5) -> List[str]:
        """Get context data for special merged range"""
        import bisect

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
            content = CompareRangeAgent.get_address_content(addr_dict, addr)
            if content:
                context_contents.append(f"  {content} [left context]")

        for addr in range(start_addr, end_addr + 1):
            if addr in addr_dict:
                content = CompareRangeAgent.get_address_content(addr_dict, addr)
                if content:
                    context_contents.append(f"  {content}")

        end_idx = bisect.bisect_right(all_addrs, end_addr)
        after_end = min(len(all_addrs), end_idx + context_lines)
        context_after = all_addrs[end_idx:after_end]

        for addr in context_after:
            content = CompareRangeAgent.get_address_content(addr_dict, addr)
            if content:
                context_contents.append(f"  {content} [right context]")

        return context_contents

    def _compare_in_range_step2(self, IDA_filename: str, Objdump_filename: str,
                                 Ninja_filename: str, Ghidra_filename: str,
                                 Tady_filename: str, Disa_filename: str,
                                 FinalCompare_file: str, output_file: str) -> Dict:
        """
        Step 2: Integrate adjacent addresses and generate final output

        Returns statistics about the processing
        """
        total_start_time = time.time()
        print("="*80)
        print("开始处理数据...")
        print("="*80)

        # Read comparison result file
        print("\n[1/7] 读取比较结果文件...")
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
                    if len(parts) < 21:
                        continue

                    all_lines.append({
                        "original_line": line_num,
                        "address": self.parse_hex_address(parts[0].strip()),
                        "all_match": parts[5].strip() == "Yes",
                        "ida_Disa_match": parts[6].strip() == "Yes",
                        "ida_Tady_match": parts[7].strip() == "Yes",
                        "ida_obj_match": parts[8].strip() == "Yes",
                        "obj_ghidra": parts[9].strip() == "Yes",
                        "obj_binary": parts[10].strip() == "Yes",
                        "ghidra_binary": parts[11].strip() == "Yes",
                        "ida_ghidra_match": parts[12].strip() == "Yes",
                        "ida_binary_match": parts[13].strip() == "Yes",
                        "Disa_Tady_match": parts[14].strip() == "Yes",
                        # New pairwise relations
                        "Disa_Obj_match": parts[15].strip() == "Yes",
                        "Disa_ghidra_match": parts[16].strip() == "Yes",
                        "Disa_binary_match": parts[17].strip() == "Yes",
                        "Tady_Obj_match": parts[18].strip() == "Yes",
                        "Tady_ghidra_match": parts[19].strip() == "Yes",
                        "Tady_binary_match": parts[20].strip() == "Yes"
                    })

                    if line_num % 1000 == 0:
                        print(f"已处理 {line_num} 行...")
        except Exception as e:
            print(f"\n读取比较结果文件时出错：{e}")
            import sys
            sys.exit(1)

        print(f"读取了 {len(all_lines)} 行数据，耗时：{time.time() - start_time:.2f}秒")

        # Calculate physical adjacent addresses
        print("\n[2/7] 计算物理相邻地址...")
        start_time = time.time()

        all_lines.sort(key=lambda x: x["address"])

        for i in range(len(all_lines) - 1):
            all_lines[i]["physical_next"] = all_lines[i + 1]["address"]
        if all_lines:
            all_lines[-1]["physical_next"] = None

        print(f"计算完成，耗时：{time.time() - start_time:.2f}秒")

        # Filter matched lines and compute comparison keys
        print("\n[3/7] 过滤匹配的行并计算比较键...")
        start_time = time.time()
        rows = []
        for line in all_lines:
            if line["all_match"]:
                continue

            end_addr = line["physical_next"] - 1 if line["physical_next"] else line["address"]
            line["end_addr"] = end_addr
            line["comp_key"] = self.generate_comparison_key(line)
            rows.append(line)

        print(f"过滤后有 {len(rows)} 行，耗时：{time.time() - start_time:.2f}秒")

        # Merge consecutive ranges with same comparison key
        print("\n[4/7] 合并连续的相同比较键...")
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

        print(f"合并后有 {len(merged)} 个范围，耗时：{time.time() - start_time:.2f}秒")

        # Special merge - handle consecutive addresses with different relations
        print("\n[4.5/7] 执行特殊合并...")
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

        print(f"特殊合并后有 {len(special_merged)} 个范围，耗时：{time.time() - start_time:.2f}秒")

        # Read all disassembly files
        print("\n[5/7] 读取反汇编文件...")
        start_time = time.time()
        obj_files = {'opt_num': {}, 'opt_code': {}}
        ghidra_files = {'opt_num': {}, 'opt_code': {}}
        binary_files = {'opt_num': {}, 'opt_code': {}}
        ida_files = {'opt_num': {}, 'opt_code': {}}

        def read_all_files():
            with ThreadPoolExecutor(max_workers=6) as executor:
                obj_future = executor.submit(self.read_file, Objdump_filename)
                ghidra_future = executor.submit(self.read_file, Ghidra_filename)
                binary_future = executor.submit(self.read_file, Ninja_filename)
                ida_future = executor.submit(self.read_file, IDA_filename)
                tady_future = executor.submit(self.read_tady_file, Tady_filename)
                disa_future = executor.submit(self.read_tady_file, Disa_filename)

                print("  - 等待所有文件读取完成...")

                obj_files['opt_num'], obj_files['opt_code'] = obj_future.result()
                print("  - Objdump 文件读取完成")

                ghidra_files['opt_num'], ghidra_files['opt_code'] = ghidra_future.result()
                print("  - Ghidra 文件读取完成")

                binary_files['opt_num'], binary_files['opt_code'] = binary_future.result()
                print("  - BinaryNinja 文件读取完成")

                ida_files['opt_num'], ida_files['opt_code'] = ida_future.result()
                print("  - IDA 文件读取完成")

                tady_addrs = tady_future.result()
                print("  - Tady 文件读取完成")

                disa_addrs = disa_future.result()
                print("  - Disa 文件读取完成")

                return tady_addrs, disa_addrs

        tady_addrs, disa_addrs = read_all_files()
        print(f"文件读取完成，总耗时：{time.time() - start_time:.2f}秒")

        # Create address lookup cache
        print("\n[6/7] 创建地址查找缓存...")
        start_time = time.time()

        def clean_hex_address(addr_str):
            cleaned = ''.join(c for c in addr_str if c.isalnum())
            hex_only = ''.join(c for c in cleaned if c in '0123456789abcdefABCDEF')
            return hex_only if hex_only else '0'

        try:
            print("  - 处理 Objdump 地址...")
            obj_addr_ints = {}
            for i, addr in enumerate(obj_files['opt_num']):
                try:
                    clean_addr = clean_hex_address(addr)
                    obj_addr_ints[int(clean_addr, 16)] = (
                        obj_files['opt_num'].get(addr, ""),
                        obj_files['opt_code'].get(addr, "")
                    )
                except ValueError:
                    print(f"警告：无法转换 Objdump 地址：{addr}")
                if i % 10000 == 0 and i > 0:
                    print(f"    已处理 {i} 个 Objdump 地址...")

            print("  - 处理 Ghidra 地址...")
            ghidra_addr_ints = {}
            for i, addr in enumerate(ghidra_files['opt_num']):
                try:
                    clean_addr = clean_hex_address(addr)
                    ghidra_addr_ints[int(clean_addr, 16)] = (
                        ghidra_files['opt_num'].get(addr, ""),
                        ghidra_files['opt_code'].get(addr, "")
                    )
                except ValueError:
                    print(f"警告：无法转换 Ghidra 地址：{addr}")
                if i % 10000 == 0 and i > 0:
                    print(f"    已处理 {i} 个 Ghidra 地址...")

            print("  - 处理 BinaryNinja 地址...")
            binary_addr_ints = {}
            for i, addr in enumerate(binary_files['opt_num']):
                try:
                    clean_addr = clean_hex_address(addr)
                    binary_addr_ints[int(clean_addr, 16)] = (
                        binary_files['opt_num'].get(addr, ""),
                        binary_files['opt_code'].get(addr, "")
                    )
                except ValueError:
                    print(f"警告：无法转换 BinaryNinja 地址：{addr}")
                if i % 10000 == 0 and i > 0:
                    print(f"    已处理 {i} 个 BinaryNinja 地址...")

            print("  - 处理 IDA 地址...")
            ida_addr_ints = {}
            for i, addr in enumerate(ida_files['opt_num']):
                try:
                    clean_addr = clean_hex_address(addr)
                    ida_addr_ints[int(clean_addr, 16)] = (
                        ida_files['opt_num'].get(addr, ""),
                        ida_files['opt_code'].get(addr, "")
                    )
                except ValueError:
                    print(f"警告：无法转换 IDA 地址：{addr}")
                if i % 10000 == 0 and i > 0:
                    print(f"    已处理 {i} 个 IDA 地址...")

            print("  - 处理 Tady 地址...")
            tady_addr_ints = set()
            for i, addr in enumerate(tady_addrs):
                try:
                    clean_addr = clean_hex_address(addr)
                    tady_addr_ints.add(int(clean_addr, 16))
                except ValueError:
                    print(f"警告：无法转换 Tady 地址：{addr}")
                if i % 10000 == 0 and i > 0:
                    print(f"    已处理 {i} 个 Tady 地址...")

            print("  - 处理 Disa 地址...")
            disa_addr_ints = set()
            for i, addr in enumerate(disa_addrs):
                try:
                    clean_addr = clean_hex_address(addr)
                    disa_addr_ints.add(int(clean_addr, 16))
                except ValueError:
                    print(f"警告：无法转换 Disa 地址：{addr}")
                if i % 10000 == 0 and i > 0:
                    print(f"    已处理 {i} 个 Disa 地址...")
        except Exception as e:
            print(f"创建地址缓存时出错：{e}")
        print(f"创建缓存完成，耗时：{time.time() - start_time:.2f}秒")

        # Generate enhanced output
        print("\n[7/7] 生成增强输出...")
        start_time = time.time()
        enhanced_output = []

        batch_size = 100
        total_batches = (len(special_merged) + batch_size - 1) // batch_size

        for batch_start in range(0, len(special_merged), batch_size):
            batch_end = min(batch_start + batch_size, len(special_merged))
            current_batch = batch_start // batch_size + 1
            print(f"\n处理批次 {current_batch}/{total_batches} (范围 {batch_start+1}-{batch_end}/{len(special_merged)})...")

            batch_items = special_merged[batch_start:batch_end]
            batch_outputs = []

            for item_idx, item in enumerate(batch_items, 1):
                if item_idx % 10 == 0 or item_idx == len(batch_items):
                    print(f"  - 批次 {current_batch}: 处理项目 {item_idx}/{len(batch_items)}...")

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
                        # Use unified relation description
                        desc = self.generate_unified_relation_desc(sub_range['key'])
                        sub_output = f"#{range_str} {desc}"
                        sub_outputs.append(sub_output)

                    obj_contents = []
                    ghidra_contents = []
                    binary_contents = []
                    ida_contents = []
                    tady_contents = []
                    disa_contents = []

                    addr_range = set(range(overall_start, overall_end + 1))

                    obj_addrs_in_range = addr_range.intersection(obj_addr_ints.keys())
                    ghidra_addrs_in_range = addr_range.intersection(ghidra_addr_ints.keys())
                    binary_addrs_in_range = addr_range.intersection(binary_addr_ints.keys())
                    ida_addrs_in_range = addr_range.intersection(ida_addr_ints.keys())
                    tady_addrs_in_range = addr_range.intersection(tady_addr_ints)
                    disa_addrs_in_range = addr_range.intersection(disa_addr_ints)

                    for addr in sorted(obj_addrs_in_range):
                        content = self.get_address_content(obj_addr_ints, addr)
                        if content:
                            obj_contents.append(f"  {content}")

                    for addr in sorted(ghidra_addrs_in_range):
                        content = self.get_address_content(ghidra_addr_ints, addr)
                        if content:
                            ghidra_contents.append(f"  {content}")

                    for addr in sorted(binary_addrs_in_range):
                        content = self.get_address_content(binary_addr_ints, addr)
                        if content:
                            binary_contents.append(f"  {content}")

                    for addr in sorted(ida_addrs_in_range):
                        content = self.get_address_content(ida_addr_ints, addr)
                        if content:
                            ida_contents.append(f"  {content}")

                    for addr in sorted(tady_addrs_in_range):
                        tady_contents.append(f"  {addr:x}: <Address>")

                    for addr in sorted(disa_addrs_in_range):
                        disa_contents.append(f"  {addr:x}: <Address>")

                    # Get context
                    obj_context = self.get_special_range_context(obj_addr_ints, overall_start, overall_end)
                    if obj_context:
                        start_context = [line for line in obj_context if "[left context]" in line]
                        end_context = [line for line in obj_context if "[right context]" in line]
                        if start_context:
                            obj_contents = start_context + obj_contents
                        if end_context:
                            obj_contents = obj_contents + end_context

                    ghidra_context = self.get_special_range_context(ghidra_addr_ints, overall_start, overall_end)
                    if ghidra_context:
                        start_context = [line for line in ghidra_context if "[left context]" in line]
                        end_context = [line for line in ghidra_context if "[right context]" in line]
                        if start_context:
                            ghidra_contents = start_context + ghidra_contents
                        if end_context:
                            ghidra_contents = ghidra_contents + end_context

                    binary_context = self.get_special_range_context(binary_addr_ints, overall_start, overall_end)
                    if binary_context:
                        start_context = [line for line in binary_context if "[left context]" in line]
                        end_context = [line for line in binary_context if "[right context]" in line]
                        if start_context:
                            binary_contents = start_context + binary_contents
                        if end_context:
                            binary_contents = binary_contents + end_context

                    ida_context = self.get_special_range_context(ida_addr_ints, overall_start, overall_end)
                    if ida_context:
                        start_context = [line for line in ida_context if "[left context]" in line]
                        end_context = [line for line in ida_context if "[right context]" in line]
                        if start_context:
                            ida_contents = start_context + ida_contents
                        if end_context:
                            ida_contents = ida_contents + end_context

                    tady_context = self.get_special_range_context(tady_addr_ints, overall_start, overall_end)
                    if tady_context:
                        start_context = [line for line in tady_context if "[left context]" in line]
                        end_context = [line for line in tady_context if "[right context]" in line]
                        if start_context:
                            tady_contents = start_context + tady_contents
                        if end_context:
                            tady_contents = tady_contents + end_context

                    disa_context = self.get_special_range_context(disa_addr_ints, overall_start, overall_end)
                    if disa_context:
                        start_context = [line for line in disa_context if "[left context]" in line]
                        end_context = [line for line in disa_context if "[right context]" in line]
                        if start_context:
                            disa_contents = start_context + disa_contents
                        if end_context:
                            disa_contents = disa_contents + end_context

                    output_block = [
                        special_header,
                        "\n".join(sub_outputs),
                        "@Objdump:\n" + "\n".join(obj_contents) if obj_contents else "@Objdump:\n无相关数据",
                        "@Ghidra:\n" + "\n".join(ghidra_contents) if ghidra_contents else "@Ghidra:\n无相关数据",
                        "@BinaryNinja:\n" + "\n".join(binary_contents) if binary_contents else "@BinaryNinja:\n无相关数据",
                        "@IDA:\n" + "\n".join(ida_contents) if ida_contents else "@IDA:\n无相关数据",
                        "@Tady:\n" + "\n".join(tady_contents) if tady_contents else "@Tady:\n无相关数据",
                        "@Disa:\n" + "\n".join(disa_contents) if disa_contents else "@Disa:\n无相关数据"
                    ]
                    batch_outputs.append("\n".join(output_block))
                else:
                    start = item['start']
                    end = item['end']
                    range_str = f"{start:x}-{end:x}" if start != end else f"{start:x}"
                    # Use unified relation description
                    desc = self.generate_unified_relation_desc(item['key'])

                    obj_contents = []
                    ghidra_contents = []
                    binary_contents = []
                    ida_contents = []
                    tady_contents = []
                    disa_contents = []

                    max_addresses = 1000
                    if end - start > max_addresses:
                        print(f"警告：范围 {range_str} 过大 ({end-start+1} 个地址)，限制为 {max_addresses} 个地址")
                        end = start + max_addresses - 1

                    addr_range = set(range(start, end + 1))

                    obj_addrs_in_range = addr_range.intersection(obj_addr_ints.keys())
                    ghidra_addrs_in_range = addr_range.intersection(ghidra_addr_ints.keys())
                    binary_addrs_in_range = addr_range.intersection(binary_addr_ints.keys())
                    ida_addrs_in_range = addr_range.intersection(ida_addr_ints.keys())
                    tady_addrs_in_range = addr_range.intersection(tady_addr_ints)
                    disa_addrs_in_range = addr_range.intersection(disa_addr_ints)

                    for addr in sorted(obj_addrs_in_range):
                        content = self.get_address_content(obj_addr_ints, addr)
                        if content:
                            obj_contents.append(f"  {content}")

                    for addr in sorted(ghidra_addrs_in_range):
                        content = self.get_address_content(ghidra_addr_ints, addr)
                        if content:
                            ghidra_contents.append(f"  {content}")

                    for addr in sorted(binary_addrs_in_range):
                        content = self.get_address_content(binary_addr_ints, addr)
                        if content:
                            binary_contents.append(f"  {content}")

                    for addr in sorted(ida_addrs_in_range):
                        content = self.get_address_content(ida_addr_ints, addr)
                        if content:
                            ida_contents.append(f"  {content}")

                    for addr in sorted(tady_addrs_in_range):
                        tady_contents.append(f"  {addr:x}: <Address>")

                    for addr in sorted(disa_addrs_in_range):
                        disa_contents.append(f"  {addr:x}: <Address>")

                    # Get context
                    obj_context = self.get_context_data_optimized(obj_addr_ints, start, end)
                    if obj_context:
                        start_context = [line for line in obj_context if "[left context]" in line]
                        end_context = [line for line in obj_context if "[right context]" in line]
                        if start_context:
                            obj_contents = start_context + obj_contents
                        if end_context:
                            obj_contents = obj_contents + end_context

                    ghidra_context = self.get_context_data_optimized(ghidra_addr_ints, start, end)
                    if ghidra_context:
                        start_context = [line for line in ghidra_context if "[left context]" in line]
                        end_context = [line for line in ghidra_context if "[right context]" in line]
                        if start_context:
                            ghidra_contents = start_context + ghidra_contents
                        if end_context:
                            ghidra_contents = ghidra_contents + end_context

                    binary_context = self.get_context_data_optimized(binary_addr_ints, start, end)
                    if binary_context:
                        start_context = [line for line in binary_context if "[left context]" in line]
                        end_context = [line for line in binary_context if "[right context]" in line]
                        if start_context:
                            binary_contents = start_context + binary_contents
                        if end_context:
                            binary_contents = binary_contents + end_context

                    ida_context = self.get_context_data_optimized(ida_addr_ints, start, end)
                    if ida_context:
                        start_context = [line for line in ida_context if "[left context]" in line]
                        end_context = [line for line in ida_context if "[right context]" in line]
                        if start_context:
                            ida_contents = start_context + ida_contents
                        if end_context:
                            ida_contents = ida_contents + end_context

                    tady_context = self.get_context_data_optimized(tady_addr_ints, start, end)
                    if tady_context:
                        start_context = [line for line in tady_context if "[left context]" in line]
                        end_context = [line for line in tady_context if "[right context]" in line]
                        if start_context:
                            tady_contents = start_context + tady_contents
                        if end_context:
                            tady_contents = tady_contents + end_context

                    disa_context = self.get_context_data_optimized(disa_addr_ints, start, end)
                    if disa_context:
                        start_context = [line for line in disa_context if "[left context]" in line]
                        end_context = [line for line in disa_context if "[right context]" in line]
                        if start_context:
                            disa_contents = start_context + disa_contents
                        if end_context:
                            disa_contents = disa_contents + end_context

                    output_block = [
                        f"#{range_str} {desc}",
                        "@Objdump:\n" + "\n".join(obj_contents) if obj_contents else "@Objdump:\n无相关数据",
                        "@Ghidra:\n" + "\n".join(ghidra_contents) if ghidra_contents else "@Ghidra:\n无相关数据",
                        "@BinaryNinja:\n" + "\n".join(binary_contents) if binary_contents else "@BinaryNinja:\n无相关数据",
                        "@IDA:\n" + "\n".join(ida_contents) if ida_contents else "@IDA:\n无相关数据",
                        "@Tady:\n" + "\n".join(tady_contents) if tady_contents else "@Tady:\n无相关数据",
                        "@Disa:\n" + "\n".join(disa_contents) if disa_contents else "@Disa:\n无相关数据"
                    ]
                    batch_outputs.append("\n".join(output_block))

            enhanced_output.extend(batch_outputs)

            if batch_end == len(special_merged) or batch_end % 500 == 0:
                print(f"写入中间结果到文件...")
                with open(output_file, "w", encoding='utf-8') as f:
                    f.write("\n\n".join(enhanced_output))

        print("\n写入最终结果到文件...")
        with open(output_file, "w", encoding='utf-8') as f:
            f.write("\n\n".join(enhanced_output))

        total_time = time.time() - total_start_time
        print("\n" + "="*80)
        print(f"处理完成! 总耗时：{total_time:.2f}秒 ({total_time/60:.2f}分钟)")
        print("="*80)

        return {
            'total_time': total_time,
            'total_ranges': len(special_merged),
            'special_ranges': sum(1 for item in special_merged if item.get('is_special', False))
        }

    # ==================== Main Analysis Method ====================

    def analyze(self, data: Any) -> AgentResult:
        """
        Perform integrated comparison and range analysis

        Args:
            data: Dictionary containing:
                - dataset_path: Path to dataset directory
                - file_name: Name of file to process (without prefix/suffix)
                Or a list of file names to process

        Returns:
            AgentResult with analysis results
        """
        self.start()

        try:
            results_data = {
                'processed_files': [],
                'summary': {}
            }

            # Handle different input types
            if isinstance(data, dict):
                dataset_path = data.get('dataset_path')
                file_names = data.get('file_names')

                if not dataset_path:
                    dataset_path = DEFAULT_DATASET_PATHS[0]

                if isinstance(file_names, str):
                    file_names = [file_names]

                if not file_names:
                    # Process all files in IDA folder
                    ida_path = Path(dataset_path) / "IDA"
                    if ida_path.exists():
                        file_names = []
                        for f in ida_path.iterdir():
                            if f.name.startswith("IDA_") and f.name.endswith(".txt"):
                                file_names.append(f.name[4:-4])
                        # Sort file names for consistent ordering
                        file_names.sort()

                print(f"\n发现 {len(file_names)} 个文件待处理")

                for i, file_name in enumerate(file_names, 1):
                    print(f"\n[{i}/{len(file_names)}] 处理文件：{file_name}")
                    try:
                        result = self._process_single_file(dataset_path, file_name)
                        if result:
                            results_data['processed_files'].append(result)
                            print(f"  成功处理：{file_name}")
                        else:
                            print(f"  跳过：{file_name} (文件不存在)")
                    except Exception as e:
                        print(f"  处理失败：{file_name} - 错误：{e}")
                        # Continue processing other files
                        continue

            elif isinstance(data, list):
                # List of file names
                for file_name in data:
                    result = self._process_single_file(
                        DEFAULT_DATASET_PATHS[0], file_name
                    )
                    if result:
                        results_data['processed_files'].append(result)

            # Generate summary
            results_data['summary'] = {
                'total_files_processed': len(results_data['processed_files']),
                'total_addresses_processed': sum(
                    r.get('total_addresses', 0) for r in results_data['processed_files']
                ),
                'total_ranges_generated': sum(
                    r.get('total_ranges', 0) for r in results_data['processed_files']
                )
            }

            self.finish()
            return self.create_result(
                success=True,
                data=results_data,
                metadata={
                    'execution_time': self.get_execution_time(),
                    'files_processed': len(results_data['processed_files'])
                }
            )

        except Exception as e:
            self.finish()
            return self.create_result(
                success=False,
                errors=[str(e)]
            )

    def _process_single_file(self, dataset_path: str, file_name: str) -> Optional[Dict]:
        """Process a single file through both steps"""
        dataset_path = Path(dataset_path)

        # Build file paths
        IDA_path = dataset_path / "IDA"
        Objdump_path = dataset_path / "Objdump"
        Ninja_path = dataset_path / "Ninja"
        Ghidra_path = dataset_path / "Ghidra"
        Tady_path = dataset_path / "Tady"
        Disa_path = dataset_path / "Disa"

        # Output directory - Final_Range_agent
        output_dir = dataset_path / "Final_Range_agent"
        output_dir.mkdir(parents=True, exist_ok=True)

        IDA_filename = IDA_path / f"IDA_{file_name}.txt"
        Objdump_filename = Objdump_path / f"obj_{file_name}.txt"
        Ninja_filename = Ninja_path / f"Binary_Ninja_{file_name}.txt"
        Ghidra_filename = Ghidra_path / f"Ghidra_{file_name}.txt"
        Tady_filename = Tady_path / f"Tady_{file_name}.txt"
        Disa_filename = Disa_path / f"Disa_{file_name}.txt"

        # Check if all files exist
        missing_files = []
        for fn, fp in [("IDA", IDA_filename), ("Objdump", Objdump_filename),
                       ("Ninja", Ninja_filename), ("Ghidra", Ghidra_filename),
                       ("Tady", Tady_filename), ("Disa", Disa_filename)]:
            if not fp.exists():
                missing_files.append(fn)

        if missing_files:
            # Some disassembler outputs are missing for this binary
            return None

        # Step 1: Generate pairwise comparison
        compare_file = output_dir / f"Compare_{file_name}.txt"
        print(f"\n=== 第一步：生成两两差分分析结果 ===")
        total_addresses = self._compare_files_step1(
            str(Objdump_filename), str(Ghidra_filename), str(Ninja_filename),
            str(IDA_filename), str(Tady_filename), str(Disa_filename),
            str(compare_file)
        )

        # Step 2: Generate range integration
        range_file = output_dir / f"Range_{file_name}.txt"
        print(f"\n=== 第二步：生成范围整合结果 ===")
        stats = self._compare_in_range_step2(
            str(IDA_filename), str(Objdump_filename), str(Ninja_filename),
            str(Ghidra_filename), str(Tady_filename), str(Disa_filename),
            str(compare_file), str(range_file)
        )

        result = {
            'file_name': file_name,
            'compare_file': str(compare_file),
            'range_file': str(range_file),
            'total_addresses': total_addresses,
            'total_ranges': stats.get('total_ranges', 0),
            'special_ranges': stats.get('special_ranges', 0),
            'execution_time': stats.get('total_time', 0)
        }

        return result
