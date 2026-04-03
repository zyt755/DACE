"""
Main data loader for disassembler comparison data
"""
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
import pandas as pd
from tqdm import tqdm

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from utils.helpers import (
    parse_range_line,
    parse_compare_file,
    parse_statistic_file,
    categorize_disagreement
)


@dataclass
class RangeEntry:
    """Represents a single range entry from Final_Range"""
    start_addr: str
    end_addr: Optional[str]
    agreements: List[List[str]]
    disagreements: List[Tuple[List[str], List[str]]]
    comment: str = ""
    source_file: str = ""
    raw_line: str = ""

    @property
    def address_key(self) -> str:
        """Get address as sortable key"""
        return f"{int(self.start_addr, 16):016x}"

    @property
    def all_disassemblers(self) -> set:
        """Get all disassemblers mentioned"""
        result = set()
        for agr in self.agreements:
            result.update(agr)
        for left, right in self.disagreements:
            result.update(left)
            result.update(right)
        return result


@dataclass
class StatisticEntry:
    """Represents statistics from a single binary"""
    binary_name: str
    metrics: Dict[str, float]


@dataclass
class CompareEntry:
    """Represents a comparison entry with detailed disassembler output"""
    start_addr: str
    end_addr: Optional[str]
    header_info: Dict
    disassembler_outputs: Dict[str, str]
    source_file: str = ""


class DisassemblerDataLoader:
    """
    Main data loader for disassembler comparison data
    """

    def __init__(self, dataset_path: Path, use_agent_output: bool = False):
        self.dataset_path = Path(dataset_path)

        # Support both old and new output formats
        if use_agent_output:
            # New format from CompareRangeAgent
            self.final_range_path = self.dataset_path / "Final_Range_agent"
            self.final_compare_path = self.dataset_path / "Final_Range_agent"
        else:
            # Original format
            self.final_range_path = self.dataset_path / "Final_Range"
            self.final_compare_path = self.dataset_path / "Final_Compare"

        self.final_statistic_path = self.dataset_path / "Final_Statistic"

        # Cached data
        self._range_entries: List[RangeEntry] = []
        self._compare_entries: Dict[str, List[CompareEntry]] = {}
        self._statistics: Dict[str, StatisticEntry] = {}
        self._use_agent_output = use_agent_output

    def load_range_data(self, force_reload: bool = False) -> List[RangeEntry]:
        """Load all range data from Final_Range directory"""
        if self._range_entries and not force_reload:
            return self._range_entries

        entries = []

        if not self.final_range_path.exists():
            print(f"Warning: Final_Range path does not exist: {self.final_range_path}")
            return entries

        range_files = list(self.final_range_path.glob("*.txt"))

        for range_file in tqdm(range_files, desc="Loading range data"):
            binary_name = range_file.stem.replace("Range_", "")
            file_entries = self._parse_range_file(range_file, binary_name)
            entries.extend(file_entries)

        self._range_entries = entries
        return entries

    def _parse_range_file(self, filepath: Path, binary_name: str) -> List[RangeEntry]:
        """Parse a single range file"""
        entries = []

        # Check if this is a new Format_Range_agent file
        is_agent_format = self._use_agent_output or self._is_agent_format_file(filepath)

        if is_agent_format:
            return self._parse_agent_range_file(filepath, binary_name)

        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line or not line.startswith('#'):
                    continue

                parsed = parse_range_line(line)
                if parsed is None:
                    continue

                # Extract comment (text after the agreement patterns)
                comment = ""
                raw = parsed.get('raw', '')
                # Comment is typically at the end after all patterns
                if '\t' in raw:
                    comment = raw.split('\t')[-1].strip()

                entry = RangeEntry(
                    start_addr=parsed['start_addr'],
                    end_addr=parsed.get('end_addr'),
                    agreements=parsed.get('agreements', []),
                    disagreements=parsed.get('disagreements', []),
                    comment=comment,
                    source_file=binary_name,
                    raw_line=line
                )
                entries.append(entry)

        return entries

    def _is_agent_format_file(self, filepath: Path) -> bool:
        """Check if file is in agent format (starts with ##)"""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                first_line = f.readline().strip()
                return first_line.startswith('##')
        except:
            return False

    def _parse_agent_range_file(self, filepath: Path, binary_name: str) -> List[RangeEntry]:
        """Parse a range file from Final_Range_agent format"""
        entries = []

        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        # Split by ## block headers
        blocks = re.split(r'\n(?=##)', content)

        for block in blocks:
            block = block.strip()
            if not block:
                continue

            lines = block.split('\n')

            # Parse # relation lines within this block
            current_ranges = []
            for line in lines:
                line = line.strip()
                if line.startswith('#') and not line.startswith('##'):
                    parsed = parse_range_line(line)
                    if parsed:
                        current_ranges.append(parsed)

            # Skip if no relation info
            if not current_ranges:
                continue

            # Parse each range as a separate entry
            for parsed in current_ranges:
                entry = RangeEntry(
                    start_addr=parsed['start_addr'],
                    end_addr=parsed.get('end_addr'),
                    agreements=parsed.get('agreements', []),
                    disagreements=parsed.get('disagreements', []),
                    comment="",
                    source_file=binary_name,
                    raw_line=line
                )
                entries.append(entry)

        return entries

    def load_compare_data(self, binary_names: Optional[List[str]] = None,
                          force_reload: bool = False) -> Dict[str, List[CompareEntry]]:
        """Load comparison data from Final_Compare directory"""
        if self._compare_entries and not force_reload:
            if binary_names is None:
                return self._compare_entries
            return {k: v for k, v in self._compare_entries.items() if k in binary_names}

        compare_data = {}

        if not self.final_compare_path.exists():
            print(f"Warning: Final_Compare path does not exist: {self.final_compare_path}")
            return compare_data

        compare_files = list(self.final_compare_path.glob("*.txt"))

        for compare_file in tqdm(compare_files, desc="Loading compare data"):
            binary_name = compare_file.stem
            if binary_names and binary_name not in binary_names:
                continue

            entries = self._parse_compare_file(compare_file, binary_name)
            if entries:
                compare_data[binary_name] = entries

        self._compare_entries = compare_data
        return compare_data

    def _parse_compare_file(self, filepath: Path, binary_name: str) -> List[CompareEntry]:
        """Parse a single compare file"""
        entries = []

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

            header_info = parse_range_line(header_line)
            if header_info is None:
                continue

            # Parse disassembler outputs
            disasm_outputs = {}
            current_disasm = None
            current_output = []

            for line in lines[1:]:
                disasm_match = re.match(r'@(\w+):', line)
                if disasm_match:
                    if current_disasm and current_output:
                        disasm_outputs[current_disasm] = '\n'.join(current_output)
                    current_disasm = disasm_match.group(1)
                    current_output = []
                elif current_disasm:
                    current_output.append(line)

            if current_disasm and current_output:
                disasm_outputs[current_disasm] = '\n'.join(current_output)

            entry = CompareEntry(
                start_addr=header_info['start_addr'],
                end_addr=header_info.get('end_addr'),
                header_info=header_info,
                disassembler_outputs=disasm_outputs,
                source_file=binary_name
            )
            entries.append(entry)

        return entries

    def load_statistics(self, force_reload: bool = False) -> Dict[str, StatisticEntry]:
        """Load statistics from Final_Statistic directory"""
        if self._statistics and not force_reload:
            return self._statistics

        statistics = {}

        if not self.final_statistic_path.exists():
            print(f"Warning: Final_Statistic path does not exist: {self.final_statistic_path}")
            return statistics

        stat_files = list(self.final_statistic_path.glob("*.txt"))

        for stat_file in tqdm(stat_files, desc="Loading statistics"):
            binary_name = stat_file.stem
            metrics = parse_statistic_file(stat_file)
            statistics[binary_name] = StatisticEntry(
                binary_name=binary_name,
                metrics=metrics
            )

        self._statistics = statistics
        return statistics

    def get_range_dataframe(self) -> pd.DataFrame:
        """Convert range data to pandas DataFrame for analysis"""
        if not self._range_entries:
            self.load_range_data()

        data = []
        for entry in self._range_entries:
            row = {
                'source_file': entry.source_file,
                'start_addr': entry.start_addr,
                'end_addr': entry.end_addr,
                'address_key': entry.address_key,
                'comment': entry.comment,
                'has_disagreement': len(entry.disagreements) > 0,
                'disagreement_type': self._get_disagreement_type(entry),
                'all_disassemblers': ','.join(sorted(entry.all_disassemblers)),
            }

            # Add agreement counts
            for i, agr in enumerate(entry.agreements):
                row[f'agreement_group_{i}'] = ','.join(sorted(agr))

            # Add specific disassembler agreement info
            all_disasms = {'IDA', 'Objdump', 'Ghidra', 'BinaryNinja', 'Tady', 'Disa'}
            for disasm in all_disasms:
                row[f'{disasm}_in_majority'] = self._is_in_majority(entry, disasm)

            data.append(row)

        return pd.DataFrame(data)

    def _get_disagreement_type(self, entry: RangeEntry) -> str:
        """Determine the type of disagreement"""
        if not entry.disagreements:
            return "full_agreement"

        ml_disassemblers = {'Tady', 'Disa'}
        traditional = {'IDA', 'Objdump', 'Ghidra', 'BinaryNinja'}

        for left, right in entry.disagreements:
            left_set = set(left)
            right_set = set(right)

            if left_set.issubset(ml_disassemblers) and right_set.issubset(traditional):
                return "ml_vs_traditional"
            if right_set.issubset(ml_disassemblers) and left_set.issubset(traditional):
                return "ml_vs_traditional"

            if len(left_set) == 1 or len(right_set) == 1:
                return "single_outlier"

        return "multi_way_disagreement"

    def _is_in_majority(self, entry: RangeEntry, disasm: str) -> bool:
        """Check if disassembler is in the majority group"""
        if not entry.agreements:
            return True  # No agreement info, assume majority

        # Find the largest agreement group
        max_group = max(entry.agreements, key=len) if entry.agreements else []
        return disasm in max_group

    def get_statistics_dataframe(self, use_agent_output: bool = False) -> pd.DataFrame:
        """Convert statistics to pandas DataFrame"""
        if not self._statistics:
            if use_agent_output:
                self.generate_statistics_from_compare_agent()
            else:
                self.load_statistics()

        data = []
        for binary_name, stat_entry in self._statistics.items():
            row = {'binary_name': binary_name}
            row.update(stat_entry.metrics)
            data.append(row)

        df = pd.DataFrame(data)

        # Compute aggregate statistics if we have pairwise rates
        if 'ida_obj_rate' in df.columns:
            # IDA average rate against all other 5 disassemblers
            df['ida_avg_rate'] = df[[
                'ida_obj_rate', 'ida_ghi_rate', 'ida_bin_rate',
                'ida_tady_rate', 'ida_disa_rate'
            ]].mean(axis=1, skipna=True)

        return df

    def generate_statistics_from_compare_agent(self, force_reload: bool = False) -> Dict[str, StatisticEntry]:
        """
        Generate statistics from Final_Range_agent/Compare_*.txt files

        This reads the pairwise comparison results from CompareRangeAgent
        and calculates statistics for all 15 pairwise relations.

        Returns:
            Dict of binary_name -> StatisticEntry with all 15 relations
        """
        compare_dir = self.dataset_path / 'Final_Range_agent'
        statistic_dir = self.dataset_path / 'Final_Statistic'

        if not compare_dir.exists():
            print(f"Warning: Final_Range_agent directory not found: {compare_dir}")
            return {}

        compare_files = list(compare_dir.glob('Compare_*.txt'))
        if not compare_files:
            print(f"Warning: No Compare_*.txt files found in {compare_dir}")
            return {}

        statistics = {}

        for compare_file in compare_files:
            binary_name = compare_file.stem.replace('Compare_', '')
            metrics = self._parse_compare_file_for_stats(compare_file)

            if metrics:
                statistics[binary_name] = StatisticEntry(
                    binary_name=binary_name,
                    metrics=metrics
                )

        self._statistics = statistics
        return statistics

    def _parse_compare_file_for_stats(self, filepath: Path) -> Dict[str, float]:
        """
        Parse a Compare_*.txt file and calculate statistics for 15 pairwise relations

        Returns:
            Dict of metric_name -> rate percentage
        """
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()

        if not lines:
            return {}

        # Parse header to get column names
        header = lines[0].strip().split('\t')

        # Column name mapping (lowercase) -> output metric name
        # Note: Column names use 'Ninja' for BinaryNinja in some cases
        col_mapping = {
            'ida_disa_match': 'ida_Disa_rate',
            'ida_tady_match': 'ida_Tady_rate',
            'ida_obj_match': 'ida_obj_rate',
            'obj_ghidra_match': 'obj_Ghi_rate',
            'obj_binary_match': 'obj_bin_rate',      # Objdump-BinaryNinja
            'ghidra_binary_match': 'Ghi_bin_rate',   # Ghidra-BinaryNinja
            'ida_ghidra_match': 'ida_Ghi_rate',
            'ida_binary_match': 'ida_bin_rate',      # IDA-BinaryNinja
            'disa_tady_match': 'Disa_Tady_rate',
            'disa_obj_match': 'Disa_Obj_rate',
            'disa_ghidra_match': 'Disa_Ghi_rate',
            'disa_ninja_match': 'Disa_bin_rate',     # Disa-BinaryNinja (Ninja = BinaryNinja)
            'tady_obj_match': 'Tady_Obj_rate',
            'tady_ghidra_match': 'Tady_Ghi_rate',
            'tady_ninja_match': 'Tady_bin_rate',     # Tady-BinaryNinja (Ninja = BinaryNinja)
            'all_match': 'all_match',
        }

        # Build column index lookup
        col_indices = {col.lower(): i for i, col in enumerate(header)}

        # Count matches
        total_count = 0
        match_counts = {key: 0 for key in col_mapping.keys()}

        for line in lines[1:]:
            line = line.strip()
            if not line:
                continue

            parts = line.split('\t')
            # Fix: Allow lines with len(parts) >= len(header) - 1
            # because Comment column may be omitted when empty (no trailing tab)
            if len(parts) < len(header) - 1:
                continue

            total_count += 1

            # Count Yes for each relation column
            for col_lower, metric_name in col_mapping.items():
                if col_lower in col_indices:
                    idx = col_indices[col_lower]
                    if idx < len(parts) and parts[idx].lower() == 'yes':
                        match_counts[col_lower] += 1

        # Calculate rates
        if total_count == 0:
            return {}

        metrics = {}
        for col_lower, metric_name in col_mapping.items():
            if col_lower in match_counts:
                metrics[metric_name] = (match_counts[col_lower] / total_count) * 100

        return metrics


class MultiDatasetLoader:
    """
    Loader for multiple datasets
    """

    def __init__(self, dataset_paths: List[Path]):
        self.datasets = {
            path.name: DisassemblerDataLoader(path)
            for path in dataset_paths
        }

    def load_all(self) -> Dict[str, Dict]:
        """Load all data from all datasets"""
        results = {}
        for name, loader in self.datasets.items():
            print(f"\nLoading dataset: {name}")
            results[name] = {
                'range_data': loader.load_range_data(),
                'compare_data': loader.load_compare_data(),
                'statistics': loader.load_statistics()
            }
        return results

    def get_combined_range_dataframe(self) -> pd.DataFrame:
        """Get combined range data from all datasets"""
        dfs = []
        for name, loader in self.datasets.items():
            df = loader.get_range_dataframe()
            df['dataset'] = name
            dfs.append(df)
        return pd.concat(dfs, ignore_index=True)

    def get_combined_statistics_dataframe(self) -> pd.DataFrame:
        """Get combined statistics from all datasets"""
        dfs = []
        for name, loader in self.datasets.items():
            df = loader.get_statistics_dataframe()
            df['dataset'] = name
            dfs.append(df)
        return pd.concat(dfs, ignore_index=True)
