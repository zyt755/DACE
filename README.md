# Differential Assembly Consensus Evaluation (DACE)
From Open-Source to the Wild: Validating Disassemblers through Differential Analysis with Multi-Agent Arbitration

A multi-agent system for analyzing disassembler comparison data and extracting insights from differential analysis results.

## Overview

This project analyzes the output of 6 disassemblers (IDA Pro, Objdump, Binary Ninja, Ghidra, Tady, and Disa) to:

1. **Compute accuracy metrics** - Determine which disassemblers agree with the majority
2. **Identify patterns** - Find systematic differences between ML-based and traditional disassemblers
3. **Detect corner cases** - Discover edge cases where disassemblers disagree
4. **Generate reports** - Produce comprehensive analysis reports

## Architecture

```
DisassemblerAnalysisAgent/
├── agents/
│   ├── base_agent.py          # Abstract base class for all agents
│   ├── statistics_agent.py    # Statistical analysis
│   ├── pattern_agent.py       # Pattern recognition
│   └── report_agent.py        # Report generation
├── analyzers/
│   ├── accuracy_analyzer.py   # Accuracy computation
│   └── corner_case_analyzer.py # Corner case detection
├── data_loaders/
│   └── data_loader.py         # Data loading and parsing
├── utils/
│   └── helpers.py             # Utility functions
├── config.py                  # Configuration
└── main.py                    # Entry point
```

## Installation

```bash
cd DisassemblerAnalysisAgent
pip install -r requirements.txt
```

## Usage

### Basic Analysis

# Quick Walk Through

1. use IDA, Ghidra, Ojbdump, Binary Ninja, Disa, Tady, Objdump to disassemble the target file, and put the result under `./raw_data/{disassembler}` folder.

2. clean the data

``` 
python scripts/IDA_clean.py
python scripts/BinaryNinja_clean.py
python scripts/Objdump_clean.py
python scripts/Ghidra_clean.py
python scripts/Tady_clean.py
python scripts/Disa.py

```

3. differential analysis

``` 
python DisassemblerAnalysisAgent/run_compare_range.py {Dataset} all
```

4. statistic analysis
```
python scripts/Statistic_0.py
```

### Command Line Options

```
# Analyze a specific dataset
python main.py -d ../testDisassembly/WildDataset

# Analyze all available datasets
python main.py

-d, --dataset      Path to dataset directory
-o, --output       Output directory for reports
-v, --verbose      Enable verbose output
--list-datasets    List available datasets
```

## Data Format

The agent expects data in the following structure:

```
Dataset/
├── Final_Range/         # Range comparison results
├── Final_Compare/       # Detailed comparison data
└── Final_Statistic/     # Per-binary statistics
```

## Output

The agent generates:

1. **Executive Summary** (`{dataset}_executive_summary.md`)
   - Key findings
   - Disassembler rankings
   - Overall statistics

2. **Statistical Report** (`{dataset}_statistics.md`)
   - Aggregate metrics
   - Per-binary statistics
   - Pairwise agreement rates

3. **Pattern Report** (`{dataset}_patterns.md`)
   - Detected patterns
   - Corner case breakdown
   - Severity analysis

4. **Disassembler Performance Report** (`{dataset}_disassembler_performance.md`)
   - Per-disassembler analysis
   - ML vs Traditional comparison
   - Recommendations

5. **Full JSON Export** (`{dataset}_full_export.json`)
   - Complete data export for further analysis

## Agents

### StatisticsAgent

Computes statistical metrics including:
- Per-binary agreement rates
- Aggregate statistics (mean, std, min, max, median)
- Per-disassembler performance metrics
- Pairwise agreement rates

### PatternAgent

Identifies patterns such as:
- ML-based vs Traditional disassembler disagreements
- Single outlier patterns
- Comment-based patterns (inline data, jump tables, etc.)
- Address range patterns

### ReportAgent

Generates comprehensive reports in multiple formats:
- Markdown for human reading
- JSON for programmatic access

## Configuration

Edit `config.py` to customize:

```python
# Dataset paths
DEFAULT_DATASET_PATHS = [
    PROJECT_ROOT / "testDisassembly" / "WildDataset",
    # ...
]

# Analysis thresholds
confidence_threshold: float = 0.8
min_support: int = 10
```

## Example Output

```
╔═══════════════════════════════════════════════════════════╗
║        Disassembler Analysis Agent                        ║
║        Multi-Agent Architecture for                       ║
║        Disassembler Comparison Analysis                   ║
╚═══════════════════════════════════════════════════════════╝

============================================================
Analyzing dataset: WildDataset
============================================================

[1/4] Loading data...
  - Loaded 15234 range entries
  - Loaded statistics for 39 binaries
  - Loaded compare data for 39 binaries

[2/4] Running statistical analysis...
  - Statistical analysis completed

[3/4] Running pattern recognition...
  - Found 3421 patterns
  - Found 892 corner cases

[4/4] Generating reports...
  - Generated reports:
    * /path/to/output/reports/WildDataset_executive_summary.md
    * /path/to/output/reports/WildDataset_statistics.md
    * /path/to/output/reports/WildDataset_patterns.md
    * /path/to/output/reports/WildDataset_disassembler_performance.md
    * /path/to/output/reports/WildDataset_full_export.json

============================================================
ANALYSIS COMPLETE
============================================================
```

## Key Metrics

### Pairwise Agreement Rates

| Metric | Description |
|--------|-------------|
| `all_match` | All 6 disassemblers agree |
| `ida_obj_rate` | IDA agrees with Objdump |
| `ida_ghi_rate` | IDA agrees with Ghidra |
| `ida_bin_rate` | IDA agrees with Binary Ninja |
| `ida_tady_rate` | IDA agrees with Tady |
| `ida_disa_rate` | IDA agrees with Disa |
| `obj_Ghi_rate` | Objdump agrees with Ghidra |
| `obj_bin_rate` | Objdump agrees with Binary Ninja |
| `Ghi_bin_rate` | Ghidra agrees with Binary Ninja |
| `Disa_Tady_rate` | Disa agrees with Tady |

### Pattern Types

| Pattern | Description |
|---------|-------------|
| `ml_vs_traditional` | ML-based (Tady/Disa) vs Traditional disagreement |
| `single_outlier` | One disassembler disagrees with multiple others |
| `multi_way_disagreement` | Complex multi-party disagreement |
| `inline_data` | Data embedded in code section |
| `jump_table` | Jump table handling differences |
| `nop_handling` | NOP instruction recognition |


# Requirements
1. Prepare IDA, Ghidra, Ojbdump, Binary Ninja, Disa, Tady, Objdump
