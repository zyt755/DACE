import os
import re

def main():
    cpu2006_dir = "../Dataset/cpu2006_x64_clang/benchspec/CPU2006"
    benchmarks = []

    if not os.path.exists(cpu2006_dir):

        return


    for item in os.listdir(cpu2006_dir):
        item_path = os.path.join(cpu2006_dir, item)

        if os.path.isdir(item_path) and re.match(r"^\d+\.\w+$", item):
            benchmarks.append(item)
    
    ninja_dir = "../WildDataset/Disa"
    if not os.path.exists(ninja_dir):
        return

    for bench in benchmarks:
        bench_num, bench_name = bench.split(".", 1)

        keyword = f"{bench_name}"
        new_name_template = f"Disa_{bench_num}_{bench_name}_base.amd64-m64-ccr-O0.strip.txt"

        for filename in os.listdir(ninja_dir):
            if keyword in filename:
                old_path = os.path.join(ninja_dir, filename)
                new_path = os.path.join(ninja_dir, new_name_template)

                try:
                    os.rename(old_path, new_path)
                except Exception as e:
                    print(f"failed {filename}：{e}")

if __name__ == "__main__":
    main()