"""按指定字段汇总一个 .xlsx 工作表中的记录。"""

import argparse
from math import ceil
from pathlib import Path
from unicodedata import east_asian_width
from zipfile import BadZipFile

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter


DEFAULT_GROUP_FIELD = "IP地址"
DEFAULT_UNIQUE_FIELDS = ("IP类型", "资产类型", "核心资产")
MAX_CELL_LENGTH = 32_767
MAX_CELL_LINE_BREAKS = 253
MAX_COLUMN_WIDTH = 100


def asset_text(value):
    if value is None:
        return ""
    # 同一条资产的原有换行用可见符号表示，保留各列的资产行号。
    return str(value).replace("\r\n", " ↵ ").replace("\r", " ↵ ").replace("\n", " ↵ ")


def display_width(text):
    return sum(2 if east_asian_width(char) in "WFA" else 1 for char in text)


def column_index(headings, field):
    matches = [index for index, heading in enumerate(headings) if heading.strip() == field]
    if len(matches) != 1:
        raise ValueError(f"表头中须有且仅有一列「{field}」。")
    return matches[0]


def field_names(value):
    return [field.strip() for field in value.replace("，", ",").split(",") if field.strip()]


def column_modes(headings, group_column, merge_fields, unique_fields):
    if merge_fields is None and unique_fields is None:
        available_fields = {heading.strip() for heading in headings}
        unique_fields = [
            field for field in DEFAULT_UNIQUE_FIELDS
            if field in available_fields and field != headings[group_column].strip()
        ]

    merge_columns = {column_index(headings, field) for field in merge_fields or ()}
    unique_columns = {column_index(headings, field) for field in unique_fields or ()}
    if group_column in merge_columns | unique_columns:
        raise ValueError("分组字段只能用在 --group-by 中。")
    overlap = merge_columns & unique_columns
    if overlap:
        names = "、".join(headings[column] for column in sorted(overlap))
        raise ValueError(f"这些字段同时出现在 --merge 和 --unique 中：{names}")

    modes = ["merge" if merge_fields is None else "first"] * len(headings)
    for column in merge_columns:
        modes[column] = "merge"
    for column in unique_columns:
        modes[column] = "unique"
    modes[group_column] = "group"
    return modes


def read_assets(input_path, sheet_name, header_row, group_field):
    workbook = load_workbook(input_path, read_only=True, data_only=True)
    try:
        sheets = {sheet.title: sheet for sheet in workbook.worksheets}
        if sheet_name is None:
            sheet_name = next(iter(sheets), None)
        if sheet_name not in sheets:
            raise ValueError(f"找不到工作表 {sheet_name!r}。可选工作表：{', '.join(sheets)}")

        sheet = sheets[sheet_name]
        sheet.reset_dimensions()
        rows = sheet.iter_rows(min_row=header_row, values_only=True)
        headers = [asset_text(value) for value in next(rows, ())]
        try:
            group_column = column_index(headers, group_field)
        except ValueError as error:
            raise ValueError(f"工作表「{sheet_name}」第 {header_row} 行：{error}") from error

        column_count = max(i for i, heading in enumerate(headers, 1) if heading.strip())
        groups = {}
        for row_number, row in enumerate(rows, header_row + 1):
            used_columns = next(
                (i for i in range(len(row), 0, -1) if asset_text(row[i - 1]).strip()),
                0,
            )
            if used_columns == 0:
                continue
            column_count = max(column_count, used_columns)
            value = row[group_column] if group_column < len(row) else None
            key = "" if value is None else str(value).strip()
            # 分组字段为空的记录逐行保留。
            groups.setdefault(key or row_number, []).append(row[:used_columns])

        headings = (headers + [""] * max(0, column_count - len(headers)))[:column_count]
        headings[group_column] = group_field
        return headings, group_column, groups
    finally:
        workbook.close()


def column_lines(records, column, mode):
    values = (asset_text(record[column]) if column < len(record) else "" for record in records)
    if mode == "merge":
        return list(values)
    if mode == "unique":
        return list(dict.fromkeys(value.strip() for value in values if value.strip())) or [""]
    return [next((value for value in values if value.strip()), "")]


def write_summary(headings, modes, group_field, groups, output_path):
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "按IP汇总" if group_field == DEFAULT_GROUP_FIELD else "汇总"
    alignment = Alignment(horizontal="left", vertical="top", wrap_text=True)
    header_font = Font(bold=True, color="1F2937")
    header_fill = PatternFill("solid", fgColor="E8EEF5")
    column_widths = []

    for column, heading in enumerate(headings):
        cell = sheet.cell(row=1, column=column + 1, value=heading)
        cell.data_type = "s"
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = alignment
        column_widths.append(max(14, min(MAX_COLUMN_WIDTH, display_width(heading) + 4)))

    for output_row, (key, records) in enumerate(groups.items(), 2):
        group_value = asset_text(key) if isinstance(key, str) else ""
        row_lines = 1
        for column, mode in enumerate(modes):
            lines = [group_value] if mode == "group" else column_lines(records, column, mode)
            if not any(lines):
                continue
            limit = "换行数" if len(lines) - 1 > MAX_CELL_LINE_BREAKS else None
            result = "" if limit else "\n".join(lines)
            if len(result.encode("utf-16-le")) // 2 > MAX_CELL_LENGTH:
                limit = "字符数"
            if limit:
                location = f"{group_field}「{group_value}」" if group_value else f"源表第 {key} 行"
                heading = headings[column] or get_column_letter(column + 1)
                raise ValueError(f"{location} 的「{heading}」超过 Excel 单元格允许的{limit}。")

            cell = sheet.cell(row=output_row, column=column + 1, value=result)
            cell.data_type = "s"  # 等号开头的原始文本也按文本保存。
            cell.alignment = alignment

            widths = [display_width(line) for line in lines]
            column_widths[column] = max(column_widths[column], min(MAX_COLUMN_WIDTH, max(widths) + 4))
            display_lines = sum(max(1, ceil(width / (MAX_COLUMN_WIDTH - 4))) for width in widths)
            row_lines = max(row_lines, display_lines)
        sheet.row_dimensions[output_row].height = min(409, max(18, row_lines * 16 + 2))

    for column, width in enumerate(column_widths, 1):
        sheet.column_dimensions[get_column_letter(column)].width = width
    sheet.row_dimensions[1].height = 23
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions

    output_file = output_path.open("xb")
    try:
        with output_file:
            workbook.save(output_file)
    except BaseException:
        output_path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description="按指定字段合并 Excel 数据，每个分组值输出一行。")
    parser.add_argument("input", type=Path, help="源 .xlsx 文件")
    parser.add_argument("--sheet", help="源工作表名称，默认读第一个工作表")
    parser.add_argument("--header-row", type=int, default=1, help="表头所在行，默认第 1 行")
    parser.add_argument("--group-by", default=DEFAULT_GROUP_FIELD, help="分组字段，默认 IP地址")
    parser.add_argument(
        "--merge", type=field_names,
        help="逐条换行的字段，用逗号分隔。指定后未列出的字段默认取首个非空值",
    )
    parser.add_argument(
        "--unique", type=field_names,
        help="去重后换行的字段，用逗号分隔。未指定两种字段时默认去重 IP类型、资产类型、核心资产",
    )
    parser.add_argument("-o", "--output", type=Path, help="输出 .xlsx 的路径，默认在源文件旁生成")
    args = parser.parse_args()

    group_field = args.group_by.strip()
    if not group_field:
        parser.error("请输入 --group-by 的字段名称。")
    suffix = "按IP汇总" if group_field == DEFAULT_GROUP_FIELD else "汇总"
    output_path = args.output or args.input.with_name(f"{args.input.stem}_{suffix}.xlsx")
    if args.input.suffix.lower() != ".xlsx" or output_path.suffix.lower() != ".xlsx":
        parser.error("输入和输出文件都必须是 .xlsx 格式。")
    if args.header_row < 1:
        parser.error("表头行号必须大于或等于 1。")
    if output_path.resolve() == args.input.resolve():
        parser.error("请为结果指定不同于源文件的路径。")

    try:
        headings, group_column, groups = read_assets(args.input, args.sheet, args.header_row, group_field)
        modes = column_modes(headings, group_column, args.merge, args.unique)
        write_summary(headings, modes, group_field, groups, output_path)
    except FileExistsError:
        parser.exit(1, f"输出文件已存在：{output_path}。请用 -o 指定新的文件名。\n")
    except (OSError, ValueError, BadZipFile) as error:
        parser.exit(1, f"处理失败：{error}\n")

    group_count = sum(isinstance(key, str) for key in groups)
    print(f"汇总完成：{group_count} 个分组，另有 {len(groups) - group_count} 条记录的「{group_field}」为空。")
    print(f"结果文件：{output_path.resolve()}")


if __name__ == "__main__":
    main()
