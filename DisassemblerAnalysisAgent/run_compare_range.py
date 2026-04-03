#!/usr/bin/env python3
"""
Script to run CompareRangeAgent on dataset

Usage:
    python run_compare_range.py [dataset_path] [file_name]

    dataset_path: Path to dataset directory (default: OpenDataset)
    file_name: Specific file to process, or 'all' for all files (default: all)
"""
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

from agents.compare_range_agent import CompareRangeAgent
from config import DEFAULT_DATASET_PATHS


def main():
    # Parse arguments
    dataset_path = sys.argv[1] if len(sys.argv) > 1 else None
    file_name = sys.argv[2] if len(sys.argv) > 2 else 'all'

    if dataset_path:
        dataset_path = Path(dataset_path)
        if not dataset_path.is_absolute():
            # Try to find relative to project root
            project_root = Path(__file__).parent.parent
            dataset_path = project_root / dataset_path
    else:
        dataset_path = DEFAULT_DATASET_PATHS[3]  # OpenDataset

    # Ensure path exists
    if not dataset_path.exists():
        print(f"Error: Dataset path not found: {dataset_path}")
        return

    print(f"Dataset path: {dataset_path}")
    print(f"File to process: {file_name}")

    # Create agent
    agent = CompareRangeAgent()

    # Prepare input data
    if file_name == 'all':
        input_data = {
            'dataset_path': str(dataset_path),
            'file_names': None  # Will process all files
        }
    else:
        input_data = {
            'dataset_path': str(dataset_path),
            'file_names': [file_name]
        }

    # Run analysis
    result = agent.analyze(input_data)

    if result.success:
        print("\n" + "="*80)
        print("Analysis completed successfully!")
        print(f"Files processed: {result.data['summary']['total_files_processed']}")
        print(f"Total addresses: {result.data['summary']['total_addresses_processed']}")
        print(f"Total ranges: {result.data['summary']['total_ranges_generated']}")
        print(f"Execution time: {result.metadata.get('execution_time', 0):.2f} seconds")
        print("="*80)
    else:
        print("\nAnalysis failed!")
        for error in result.errors:
            print(f"  Error: {error}")


if __name__ == "__main__":
    main()
