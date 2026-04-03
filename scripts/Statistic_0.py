import os

def calculate_and_save_rates(input_file, output_file, target_line):
    count_ida_Obj = 0
    count_ida_ghi = 0
    count_ida_bin = 0

    count_obj_ghi = 0
    count_obj_bin = 0
    count_ghi_bin = 0
    count_Tady = 0
    count_Disa = 0
    count_Disa_Tady = 0

    count_all = 0
    total = 0

    with open(input_file, 'r', encoding='utf-8') as f:
        headers = f.readline().strip().split('\t')

        try:
            idx_ida_Obj = headers.index("IDA_Obj_Match")
            idx_ida_ghi = headers.index("Obj_Ghidra_Match")
            idx_ida_bin = headers.index("Obj_Binary_Match")

            idx_obj_ghi = headers.index("Obj_Ghidra_Match")
            idx_obj_bin = headers.index("Obj_Binary_Match")
            idx_ghi_bin = headers.index("Ghidra_Binary_Match")
            idx_Tady = headers.index("IDA_Tady_Match")
            idx_Disa = headers.index("IDA_Disa_Match")
            idx_Disa_Tady = headers.index("Disa_Tady_match")

            idx_all = headers.index("All_Match")
        except ValueError as e:
            return

        for line in f:
            if not line.strip():
                continue
            cols = line.strip().split('\t')
            if len(cols) >= max(idx_obj_ghi, idx_obj_bin, idx_ghi_bin, idx_ida_Obj, idx_ida_ghi, idx_ida_bin, idx_Disa, idx_Tady, idx_Disa_Tady, idx_all) + 1:
                total += 1
                count_obj_ghi += 1 if cols[idx_obj_ghi] == 'Yes' else 0
                count_obj_bin += 1 if cols[idx_obj_bin] == 'Yes' else 0
                count_ghi_bin += 1 if cols[idx_ghi_bin] == 'Yes' else 0
                count_Tady += 1 if cols[idx_Tady] == 'Yes' else 0
                count_Disa += 1 if cols[idx_Disa] == 'Yes' else 0
                count_Disa_Tady += 1 if cols[idx_Disa_Tady] == 'Yes' else 0
                count_ida_Obj += 1 if cols[idx_ida_Obj] == 'Yes' else 0
                count_ida_ghi += 1 if cols[idx_ida_ghi] == 'Yes' else 0
                count_ida_bin += 1 if cols[idx_ida_bin] == 'Yes' else 0
                count_all += 1 if cols[idx_all] == 'Yes' else 0
            else:
                print(f"warning: {line}")

    if total == 0:
        return

    rates = (
        count_obj_ghi / total,
        count_obj_bin / total,
        count_ghi_bin / total,
        count_Tady / total,

        count_ida_Obj / total,
        count_ida_ghi / total,
        count_ida_bin / total,
        count_Disa / total, 
        count_Disa_Tady / total,
        count_all / total
    )

    formatted_rates = f"obj_Ghi_rate = {rates[0]:.4%}\n \
                        obj_bin_rate = {rates[1]:.4%}\n \
                        Ghi_bin_rate = {rates[2]:.4%}\n \
                        ida_tady_rate = {rates[3]:.4%}\n \
                        ida_obj_rate = {rates[4]:.4%}\n \
                        ida_Ghi_rate = {rates[5]:.4%}\n \
                        ida_bin_rate = {rates[6]:.4%}\n \
                        ida_Disa_rate = {rates[7]:.4%}\n \
                        Disa_Tady_rate = {rates[8]:.4%}\n \
                        all_match = {rates[9]:.4%}\n"

    try:
        with open(output_file, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except FileNotFoundError:
        lines = []

    while len(lines) <= target_line:
        lines.append('\n')

    lines[target_line] = lines[target_line].rstrip() + '\t' + formatted_rates + '\n'

    with open(output_file, 'w', encoding='utf-8') as f:
        f.writelines(lines)


def main():

    dir_path = "../WildDataset/"
    Final_dir = dir_path + "Final_Compare/"
    output_dir = dir_path + "Final_Statistic/"

    if not os.path.exists(output_dir):
        os.mkdir(output_dir)

    for file in os.listdir(Final_dir):
        input_file = Final_dir + file
        sample_id = file[ : file.find('.', 1)]
        output_file = output_dir + sample_id + ".txt"
        output_file = output_dir + file

        # if "ClipUp.exe" not in file:
        #     continue

        print(f"{input_file}, {output_file}")

        if not os.path.exists(input_file):

            return

        if os.path.exists(output_file):
            os.remove(output_file)

        calculate_and_save_rates(
            input_file = input_file,
            output_file = output_file,
            target_line = 1
        )

if __name__ == "__main__":
    main()

