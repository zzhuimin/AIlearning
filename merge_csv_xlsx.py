"""把同一套表头的 CSV 和 XLSX 文件纵向合并成一个 XLSX。"""

import argparse
import codecs
import csv
from contextlib import contextmanager
from pathlib import Path
from zipfile import BadZipFile

from openpyxl import Workbook, load_workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font
from openpyxl.utils import get_column_letter
from openpyxl.utils.exceptions import IllegalCharacterError


INPUT_EXTENSIONS = {".csv", ".xlsx"}
MAX_ROWS = 1_048_576
MAX_COLUMNS = 16_384
MAX_CELL_LENGTH = 32_767
MAX_CELL_LINE_BREAKS = 253
WRAPPED_TEXT = Alignment(vertical="top", wrap_text=True)


def input_files(paths):
    files = []
    seen = set()
    for path in paths:
        if path.is_dir():
            candidates = sorted(
                (file for file in path.iterdir() if file.is_file()
                 and file.suffix.lower() in INPUT_EXTENSIONS and not file.name.startswith("~$")),
                key=lambda file: file.name.casefold(),
            )
        else:
            if not path.is_file() or path.suffix.lower() not in INPUT_EXTENSIONS:
                raise ValueError(f"找不到 CSV 或 XLSX 输入文件：{path}")
            candidates = [path]
        for file in candidates:
            resolved = file.resolve()
            if resolved not in seen:
                files.append(file)
                seen.add(resolved)
    if not files:
        raise ValueError("没有找到可合并的 CSV 或 XLSX 文件。")
    return files


def detect_encoding(path):
    with path.open("rb") as file:
        if file.read(2) in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
            return "utf-16"
    try:
        with path.open(encoding="utf-8-sig", newline="") as file:
            while file.read(1024 * 1024):
                pass
    except UnicodeDecodeError:
        return "gb18030"
    return "utf-8-sig"


@contextmanager
def read_rows(path, sheet_name, encoding, delimiter):
    if path.suffix.lower() == ".csv":
        with path.open(encoding=encoding or detect_encoding(path), newline="") as file:
            yield csv.reader(file, delimiter=delimiter, strict=True)
        return

    workbook = load_workbook(path, read_only=True, data_only=True)
    try:
        names = [sheet.title for sheet in workbook.worksheets]
        if not names or (sheet_name is not None and sheet_name not in names):
            raise ValueError(f"找不到工作表 {sheet_name!r}。可选工作表：{'、'.join(names)}")
        sheet = workbook[sheet_name if sheet_name is not None else names[0]]
        sheet.reset_dimensions()
        yield sheet.iter_rows()
    finally:
        workbook.close()


def cell_value(cell):
    return cell if isinstance(cell, str) or cell is None else cell.value


def trim_empty_tail(values):
    last = len(values)
    while last and cell_value(values[last - 1]) in (None, ""):
        last -= 1
    return values[:last]


def get_header(rows):
    for row in rows:
        headings = ["" if value is None else str(value).strip() for value in map(cell_value, row)]
        headings = trim_empty_tail(headings)
        if headings:
            return headings
    raise ValueError("没有找到表头。")


def column_order(headings, expected):
    if headings == expected:
        return range(len(headings))
    if len(set(headings)) == len(headings) == len(expected) and set(headings) == set(expected):
        positions = {heading: column for column, heading in enumerate(headings)}
        return [positions[heading] for heading in expected]
    missing = [name or "（空表头）" for name in expected if name not in headings]
    extra = [name or "（空表头）" for name in headings if name not in expected]
    if missing or extra:
        raise ValueError(f"表头不一致。缺少：{'、'.join(missing) or '无'}。多出：{'、'.join(extra) or '无'}。")
    raise ValueError("表头不一致。请核对重复列的数量和顺序。")


def output_cell(sheet, source):
    value = cell_value(source)
    if value in (None, ""):
        return None
    if isinstance(value, str) and (
        len(value.encode("utf-16-le")) // 2 > MAX_CELL_LENGTH or value.count("\n") > MAX_CELL_LINE_BREAKS
    ):
        raise ValueError("有单元格文本超过 Excel 的字符数或换行数上限。")
    cell = WriteOnlyCell(sheet, value=value)
    if isinstance(value, str):
        cell.data_type = "e" if getattr(source, "data_type", None) == "e" else "s"
        if "\n" in value or "\r" in value:
            cell.alignment = WRAPPED_TEXT
    number_format = getattr(source, "number_format", None)
    if number_format:
        cell.number_format = number_format
    return cell


def merge_files(files, output, sheet_name, encoding, delimiter):
    workbook = Workbook(write_only=True)
    sheet = workbook.create_sheet("合并结果")
    sheet.freeze_panes = "A2"
    headers = None
    data_rows = 0
    try:
        for path in files:
            try:
                with read_rows(path, sheet_name, encoding, delimiter) as source:
                    rows = iter(source)
                    headings = get_header(rows)
                    if headers is None:
                        headers = headings
                        if len(headers) > MAX_COLUMNS:
                            raise ValueError("列数超过 Excel 工作表上限。")
                        bold = Font(bold=True)
                        header_cells = [output_cell(sheet, value) for value in headers]
                        for column, (value, cell) in enumerate(zip(headers, header_cells), 1):
                            sheet.column_dimensions[get_column_letter(column)].width = max(15, min(45, len(value) * 2 + 3))
                            if cell is not None:
                                cell.font = bold
                        sheet.append(header_cells)

                    order = column_order(headings, headers)
                    for record, row in enumerate(rows, 1):
                        row = trim_empty_tail(row)
                        if not row:
                            continue
                        try:
                            if len(row) > len(headings):
                                raise ValueError("有数据位于表头范围外。")
                            if data_rows >= MAX_ROWS - 1:
                                raise ValueError("数据行数超过一个 Excel 工作表的容量。")
                            sheet.append([output_cell(sheet, row[i]) if i < len(row) else None for i in order])
                        except (ValueError, IllegalCharacterError) as error:
                            raise ValueError(f"表头后第 {record} 条记录：{error}") from error
                        data_rows += 1
            except (OSError, ValueError, csv.Error, BadZipFile, IllegalCharacterError) as error:
                raise ValueError(f"{path.name}：{error}") from error

        sheet.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{data_rows + 1}"
        output_file = output.open("xb")
        try:
            with output_file:
                workbook.save(output_file)
        except BaseException:
            output.unlink(missing_ok=True)
            raise
    finally:
        if not sheet.closed:
            sheet.close()
    return data_rows


def main():
    parser = argparse.ArgumentParser(description="把表头相同的 CSV 和 XLSX 纵向合并到一个工作表。")
    parser.add_argument("inputs", type=Path, nargs="+", help="待合并的文件或目录。目录仅读取直接包含的 .csv 和 .xlsx")
    parser.add_argument("-o", "--output", type=Path, default=Path("合并结果.xlsx"), help="输出路径，默认 合并结果.xlsx")
    parser.add_argument("--sheet", help="所有 XLSX 中要读取的工作表名称，默认各取第一个工作表")
    parser.add_argument("--encoding", help="手动指定 CSV 编码，例如 gb18030、utf-8-sig")
    parser.add_argument("--delimiter", default=",", help="CSV 分隔符，默认英文逗号")
    args = parser.parse_args()

    if args.output.suffix.lower() != ".xlsx":
        parser.error("输出文件必须使用 .xlsx 扩展名。")
    if len(args.delimiter) != 1 or args.delimiter in "\r\n\x00":
        parser.error("CSV 分隔符须为一个有效字符。")
    try:
        if args.encoding:
            codecs.lookup(args.encoding)
        if args.output.exists():
            raise FileExistsError(args.output)
        files = input_files(args.inputs)
        count = merge_files(files, args.output, args.sheet, args.encoding, args.delimiter)
    except FileExistsError:
        parser.exit(1, f"输出文件已存在：{args.output}。请用 -o 指定新的文件名。\n")
    except (OSError, ValueError, LookupError) as error:
        parser.exit(1, f"合并失败：{error}\n")

    print(f"已合并 {len(files)} 个文件，共 {count} 行数据。")
    print(f"结果文件：{args.output.resolve()}")


if __name__ == "__main__":
    main()
