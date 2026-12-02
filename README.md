# AIlearning 脚本索引

这里收录 `shell` 分支上的 Excel、CSV 和 IP 清单处理脚本，以及 Bash 本机检查脚本。

| 你要做什么 | 脚本 | 使用说明 |
| --- | --- | --- |
| 把表头相同的多个 CSV 或 XLSX 追加到一张表 | [`merge_csv_xlsx.py`](merge_csv_xlsx.py) | [纵向合并 CSV 和 XLSX](readme_merge_csv_xlsx.md) |
| 按 IP、设备编号等关联字段，把表 2 的列补到表 1 | [`join_excel_by_ip.py`](join_excel_by_ip.py) | [按字段关联两张 Excel 表](readme_join_excel.md) |
| 把同一张表内的重复 IP 汇总成一行 | [`merge_assets_by_ip.py`](merge_assets_by_ip.py) | [按字段汇总资产](readme_merge_assets_by_ip.md) |
| 按归属服务和目标比例给 IP 清单分批 | [`allocate-ip-batches.py`](allocate-ip-batches.py) | [IP 分批](README_allocate-ip-batches.md) |
| 查看本机 Java、NGINX 和 Apache 的检查证据 | [`x2_shell.sh`](x2_shell.sh) | [查看脚本开头的说明](x2_shell.sh#L1-L27) |

## 准备 Python 环境

在 PowerShell 中进入脚本所在目录。使用 Python 3 安装 Excel 处理依赖。

```powershell
python -m pip install openpyxl
```

运行 IP 分批脚本时，再安装 `networkx`。

```powershell
python -m pip install networkx
```

## 先汇总，再关联

如果资产表内一个 IP 有多行，且结果需要每个 IP 一行，先[汇总资产表](readme_merge_assets_by_ip.md)。然后用汇总结果作为表 1，[关联主机信息](readme_join_excel.md)。
