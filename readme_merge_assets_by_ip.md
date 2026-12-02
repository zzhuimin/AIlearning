# 按字段汇总资产

[`merge_assets_by_ip.py`](merge_assets_by_ip.py) 把一张 Excel 表中分组字段相同的记录汇总成一行。默认按 `IP地址` 分组。分组字段为空的记录各自保留一行。

## 运行

在脚本所在目录安装依赖，再传入源文件。

```powershell
python -m pip install openpyxl
python .\merge_assets_by_ip.py "资产.xlsx" -o "资产汇总.xlsx"
```

省略 `--unique` 和 `--merge` 时，脚本默认对 `IP类型`、`资产类型`、`核心资产` 去重，其余明细列逐条换行。

## 指定字段

参数填写 Excel 表头名称。多个字段用逗号分隔。

```powershell
python .\merge_assets_by_ip.py "资产.xlsx" --group-by "IP地址" --unique "IP类型,资产类型,核心资产" --merge "资产管理状态,版本,安装路径" -o "自定义汇总.xlsx"
```

| 参数 | 用法 |
| --- | --- |
| `--group-by "IP地址"` | 指定分组字段。每个非空值输出一行。 |
| `--unique "IP类型,资产类型"` | 去掉空值和重复值。不同的值按首次出现的顺序分行显示。 |
| `--merge "版本,安装路径"` | 按原顺序逐条换行，保留重复值和空位置。 |
| `--sheet "资产清单"` | 指定工作表。默认读取第一个工作表。 |
| `--header-row 3` | 指定表头行号。默认是第 1 行。 |
| `-o "资产汇总.xlsx"` | 指定输出文件。按 IP 分组时，默认在源文件旁生成 `源文件名_按IP汇总.xlsx`。其他分组字段使用 `源文件名_汇总.xlsx`。 |

只指定 `--unique` 时，其余明细列逐条换行。如果指定 `--merge`，两项参数均未列出的明细列取该组第一个非空值。

如果要让版本和安装路径逐条对应，把两列都放入 `--merge`。例如第一条资产缺少版本，版本单元格的第一行也会留空。
