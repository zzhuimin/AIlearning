
"""按 IP 左连接两张 Excel 表，表 2 的多条匹配记录在单元格内换行。"""

import argparse
from collections import defaultdict
from ipaddress import ip_address
from math import ceil
from pathlib import Path
from unicodedata import east_asian_width
from zipfile import BadZipFile

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter


MAX_CELL_LENGTH = 32_767
MAX_LINE_BREAKS = 253
MAX_COLUMN_WIDTH = 100


def cell_text(value):
    return "" if value is None else str(value)


def text_lines(value):
    return cell_text(value).replace("\r\n", "\n").replace("\r", "\n").split("\n")


def ip_key(value):
    text = cell_text(value).strip()
    if not text:
        return ""
    try:
        return str(ip_address(text))
    except ValueError:
        return text


def read_table(path, sheet_name, header_row, key_name):
    workbook = load_workbook(path, read_only=True, data_only=True)
    try:
        sheets = {sheet.title: sheet for sheet in workbook.worksheets}
        if sheet_name is None:
            sheet_name = next(iter(sheets), None)
        if sheet_name not in sheets:
            raise ValueError(f"{path.name} 找不到工作表 {sheet_name!r}。可选：{'、'.join(sheets)}")

        sheet = sheets[sheet_name]
        sheet.reset_dimensions()
        rows = sheet.iter_rows(min_row=header_row, values_only=True)
        headings = [cell_text(value).strip() for value in next(rows, ())]
        key_columns = [i for i, heading in enumerate(headings) if heading == key_name]
        if len(key_columns) != 1:
            raise ValueError(f"{path.name} 的「{sheet_name}」第 {header_row} 行须有且仅有一列「{key_name}」。")
        last_column = max(i for i, heading in enumerate(headings, 1) if heading)

        data = []
        for row in rows:
            used = next((i for i in range(len(row), 0, -1) if cell_text(row[i - 1]).strip()), 0)
            if used:
                data.append(row[:used])
                last_column = max(last_column, used)
        headings = (headings + [""] * max(0, last_column - len(headings)))[:last_column]
        return headings, key_columns[0], data
    finally:
        workbook.close()


def value_at(row, column):
    return row[column] if column < len(row) else None


def output_headers(left_headings, right_headings, right_key_column):
    headings = list(left_headings)
    used = set(headings)
    right_columns = [column for column in range(len(right_headings)) if column != right_key_column]
    for column in right_columns:
        heading = right_headings[column]
        if heading and heading in used:
            base = f"{heading}（表2）"
            heading = base
            suffix = 2
            while heading in used:
                heading = f"{base}_{suffix}"
                suffix += 1
        headings.append(heading)
        used.add(heading)
    return headings, right_columns


def joined_value(records, column, key, heading):
    if len(records) == 1:
        return value_at(records[0], column)

    # 每条表 2 记录在各字段中占一行，单条记录原有的换行用 ↵ 表示。
    lines = [" ↵ ".join(text_lines(value_at(row, column))) for row in records]
    if not any(lines):
        return None
    if len(lines) - 1 > MAX_LINE_BREAKS:
        raise ValueError(f"IP「{key}」的「{heading}」超过 Excel 单元格允许的换行数。")
    return "\n".join(lines)


def write_table_row(sheet, row_number, values, widths, key, alignment):
    row_lines = 1
    for column, value in enumerate(values):
        if value is None or value == "":
            continue
        text = cell_text(value)
        if len(text.encode("utf-16-le")) // 2 > MAX_CELL_LENGTH:
            label = f"IP「{key}」" if key else f"输出第 {row_number} 行"
            raise ValueError(f"{label} 的 {get_column_letter(column + 1)} 列超过 Excel 单元格允许的字符数。")
        cell = sheet.cell(row=row_number, column=column + 1, value=value)
        if isinstance(value, str):
            cell.data_type = "s"
        cell.alignment = alignment
        line_widths = [
            sum(2 if east_asian_width(char) in "WFA" else 1 for char in line)
            for line in text_lines(text)
        ]
        widths[column] = max(widths[column], min(MAX_COLUMN_WIDTH, max(line_widths) + 4))
        display_lines = sum(max(1, ceil(width / (MAX_COLUMN_WIDTH - 4))) for width in line_widths)
        row_lines = max(row_lines, display_lines)
    sheet.row_dimensions[row_number].height = min(409, max(18, 16 * row_lines + 2))


def merge_tables(left_table, right_table, output):
    left_headings, left_key_column, left_rows = left_table
    right_headings, right_key_column, right_rows = right_table
    headings, right_columns = output_headers(left_headings, right_headings, right_key_column)
    if len(headings) > 16_384:
        raise ValueError("合并列数超过 Excel 工作表上限。")

    right_by_ip = defaultdict(list)
    for row in right_rows:
        key = ip_key(value_at(row, right_key_column))
        if key:
            right_by_ip[key].append(row)

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "按IP合并"
    widths = [14] * len(headings)
    alignment = Alignment(vertical="top", wrap_text=True)
    header_font = Font(bold=True, color="1F2937")
    header_fill = PatternFill("solid", fgColor="E8EEF5")
    write_table_row(sheet, 1, headings, widths, "", alignment)
    sheet.row_dimensions[1].height = max(sheet.row_dimensions[1].height, 23)
    for column in range(1, len(headings) + 1):
        cell = sheet.cell(row=1, column=column)
        cell.font = header_font
        cell.fill = header_fill

    matched_rows = 0
    matched_keys = set()
    right_values_by_ip = {}
    for row_number, row in enumerate(left_rows, 2):
        key = ip_key(value_at(row, left_key_column))
        records = right_by_ip.get(key)
        values = [value_at(row, column) for column in range(len(left_headings))]
        if records:
            matched_rows += 1
            matched_keys.add(key)
            if key not in right_values_by_ip:
                right_values_by_ip[key] = [
                    joined_value(
                        records, column, key, right_headings[column] or get_column_letter(column + 1),
                    )
                    for column in right_columns
                ]
            values.extend(right_values_by_ip[key])
        write_table_row(sheet, row_number, values, widths, key, alignment)

    for column, width in enumerate(widths, 1):
        sheet.column_dimensions[get_column_letter(column)].width = width
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = f"A1:{get_column_letter(len(headings))}{len(left_rows) + 1}"

    output_file = output.open("xb")
    try:
        with output_file:
            workbook.save(output_file)
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return len(left_rows), matched_rows, len(right_by_ip.keys() - matched_keys)


def main():
    parser = argparse.ArgumentParser(description="按 IP 合并两张 .xlsx 表，以表 1 为主。")
    parser.add_argument("left", type=Path, help="表 1 的 Excel 文件")
    parser.add_argument("right", type=Path, help="表 2 的 Excel 文件")
    parser.add_argument("--left-sheet", help="表 1 的工作表名，默认第一个工作表")
    parser.add_argument("--right-sheet", help="表 2 的工作表名，默认第一个工作表")
    parser.add_argument("--left-header-row", type=int, default=1, help="表 1 的表头行号，默认 1")
    parser.add_argument("--right-header-row", type=int, default=1, help="表 2 的表头行号，默认 1")
    parser.add_argument("--left-key", default="IP地址", help="表 1 的关联字段，默认 IP地址")
    parser.add_argument("--right-key", default="主机IP", help="表 2 的关联字段，默认 主机IP")
    parser.add_argument("-o", "--output", type=Path, help="输出 .xlsx 的路径，默认在表 1 文件旁生成")
    args = parser.parse_args()

    output = args.output or args.left.with_name(f"{args.left.stem}_按IP合并.xlsx")
    if any(path.suffix.lower() != ".xlsx" for path in (args.left, args.right, output)):
        parser.error("输入和输出文件都必须是 .xlsx 格式。")
    if min(args.left_header_row, args.right_header_row) < 1:
        parser.error("表头行号必须大于或等于 1。")
    if not args.left_key.strip() or not args.right_key.strip():
        parser.error("关联字段名称不能为空。")
    if output.resolve() in {args.left.resolve(), args.right.resolve()}:
        parser.error("请为结果指定不同于输入文件的路径。")

    try:
        left = read_table(args.left, args.left_sheet, args.left_header_row, args.left_key.strip())
        right = read_table(args.right, args.right_sheet, args.right_header_row, args.right_key.strip())
        total, matched, extra = merge_tables(left, right, output)
    except FileExistsError:
        parser.exit(1, f"输出文件已存在：{output}。请用 -o 指定新的文件名。\n")
    except (OSError, ValueError, BadZipFile) as error:
        parser.exit(1, f"处理失败：{error}\n")

    print(f"表 1 共 {total} 行，匹配 {matched} 行，未匹配 {total - matched} 行。")
    print(f"表 2 有 {extra} 个 IP 未出现在表 1。")
    print(f"结果文件：{output.resolve()}")


if __name__ == "__main__":
    main()
