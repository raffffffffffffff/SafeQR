#!/usr/bin/env python3
import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from openpyxl import Workbook
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.utils import get_column_letter
from openpyxl.styles import Alignment, Font, PatternFill


ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = ROOT / "reports"


def pick_file(candidates):
  for candidate in candidates:
    path = REPORTS_DIR / candidate
    if path.exists():
      return path
  raise FileNotFoundError(f"None of files exist: {candidates}")


def load_json(path):
  with path.open("r", encoding="utf-8") as handle:
    return json.load(handle)


def load_csv_rows(path):
  with path.open("r", encoding="utf-8", newline="") as handle:
    reader = csv.DictReader(handle)
    return list(reader)


def autosize_columns(sheet, max_width=55):
  for index, column_cells in enumerate(sheet.columns, start=1):
    column_letter = get_column_letter(index)
    max_length = 0
    for cell in column_cells:
      value = "" if cell.value is None else str(cell.value)
      if len(value) > max_length:
        max_length = len(value)
    sheet.column_dimensions[column_letter].width = min(max_width, max(10, max_length + 2))


def summarize_error_reasons(rows):
  reasons = Counter()
  for row in rows:
    if str(row.get("error", "0")) != "1":
      continue
    for reason in (row.get("reasons") or "").split(" | "):
      cleaned = reason.strip()
      if cleaned:
        reasons[cleaned] += 1
  return reasons


def safe_div(numerator, denominator):
  if denominator == 0:
    return 0.0
  return numerator / denominator


def derive_metrics(summary):
  confusion = summary.get("confusion", {})
  tp = float(confusion.get("tp", 0))
  tn = float(confusion.get("tn", 0))
  fp = float(confusion.get("fp", 0))
  fn = float(confusion.get("fn", 0))
  total = max(1.0, tp + tn + fp + fn)

  precision = safe_div(tp, tp + fp)
  recall = safe_div(tp, tp + fn)
  specificity = safe_div(tn, tn + fp)
  fpr = safe_div(fp, fp + tn)
  fnr = safe_div(fn, fn + tp)
  f1 = safe_div(2 * precision * recall, precision + recall)
  accuracy = safe_div(tp + tn, total)
  balanced_accuracy = (recall + specificity) / 2.0

  mcc_denominator = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
  mcc = safe_div((tp * tn - fp * fn), mcc_denominator)

  return {
    "precision": precision,
    "recall": recall,
    "specificity": specificity,
    "fpr": fpr,
    "fnr": fnr,
    "f1": f1,
    "accuracy": accuracy,
    "balanced_accuracy": balanced_accuracy,
    "mcc": mcc,
    "errors_per_100": safe_div(fp + fn, total) * 100,
  }


def build_overview_sheet(workbook, unit_report, bench_a, bench_b):
  sheet = workbook.create_sheet("Overview")
  sheet["A1"] = "SafeQR Testing & Validation Report"
  sheet.merge_cells("A1:J1")
  sheet["A1"].font = Font(size=16, bold=True)
  sheet["A1"].alignment = Alignment(horizontal="center")

  sheet["A3"] = "Generated at:"
  sheet["B3"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

  headers = [
    "Profile",
    "Total",
    "F1 (malicious)",
    "Recall (TPR)",
    "Precision (PPV)",
    "FPR",
    "FNR",
    "Balanced Acc",
    "Errors per 100",
    "Accuracy (secondary)",
  ]
  for index, header in enumerate(headers, start=1):
    cell = sheet.cell(row=5, column=index, value=header)
    cell.font = Font(bold=True, color="FFFFFF")
    cell.fill = PatternFill("solid", fgColor="1F4E78")
    cell.alignment = Alignment(horizontal="center")

  rows = [
    ("OpenPhish (production-like)", bench_a),
    ("Mixed (hard set)", bench_b),
  ]
  for row_index, (name, payload) in enumerate(rows, start=6):
    metrics = derive_metrics(payload)
    values = [
      name,
      payload["total"],
      metrics["f1"],
      metrics["recall"],
      metrics["precision"],
      metrics["fpr"],
      metrics["fnr"],
      metrics["balanced_accuracy"],
      metrics["errors_per_100"],
      metrics["accuracy"],
    ]
    for col_index, value in enumerate(values, start=1):
      cell = sheet.cell(row=row_index, column=col_index, value=value)
      if col_index > 1:
        cell.alignment = Alignment(horizontal="center")

  sheet["A10"] = "Unit tests"
  sheet["A10"].font = Font(bold=True)
  sheet["A11"] = "Total"
  sheet["B11"] = unit_report["summary"]["total"]
  sheet["A12"] = "Passed"
  sheet["B12"] = unit_report["summary"]["passed"]
  sheet["A13"] = "Failed"
  sheet["B13"] = unit_report["summary"]["failed"]
  sheet["A14"] = "Pass rate"
  sheet["B14"] = unit_report["summary"]["passRate"] / 100
  sheet["B14"].number_format = "0.00%"

  error_chart = BarChart()
  error_chart.title = "Errors per 100 URLs"
  error_chart.y_axis.title = "Errors"
  error_chart.x_axis.title = "Profile"
  data = Reference(sheet, min_col=9, min_row=5, max_row=7)
  categories = Reference(sheet, min_col=1, min_row=6, max_row=7)
  error_chart.add_data(data, titles_from_data=True)
  error_chart.set_categories(categories)
  error_chart.height = 7
  error_chart.width = 12
  sheet.add_chart(error_chart, "I3")

  unit_chart = PieChart()
  unit_chart.title = "Unit test pass/fail"
  pie_data = Reference(sheet, min_col=2, min_row=11, max_row=13)
  pie_labels = Reference(sheet, min_col=1, min_row=11, max_row=13)
  unit_chart.add_data(pie_data, titles_from_data=False)
  unit_chart.set_categories(pie_labels)
  unit_chart.height = 7
  unit_chart.width = 8
  sheet.add_chart(unit_chart, "I12")

  autosize_columns(sheet)


def build_unit_sheet(workbook, unit_report):
  sheet = workbook.create_sheet("UnitTests")
  headers = [
    "Case",
    "Expected",
    "Verdict",
    "ML probability",
    "Passed",
    "Failures",
    "Finding kinds",
    "Reasons",
  ]
  for index, header in enumerate(headers, start=1):
    cell = sheet.cell(row=1, column=index, value=header)
    cell.font = Font(bold=True, color="FFFFFF")
    cell.fill = PatternFill("solid", fgColor="1F4E78")
    cell.alignment = Alignment(horizontal="center")

  green = PatternFill("solid", fgColor="C6EFCE")
  red = PatternFill("solid", fgColor="FFC7CE")
  for row_index, result in enumerate(unit_report["results"], start=2):
    sheet.cell(row=row_index, column=1, value=result["name"])
    sheet.cell(row=row_index, column=2, value=result["expected"])
    sheet.cell(row=row_index, column=3, value=result["verdict"])
    sheet.cell(row=row_index, column=4, value=result["mlProbability"])
    status_cell = sheet.cell(row=row_index, column=5, value="PASS" if result["passed"] else "FAIL")
    status_cell.fill = green if result["passed"] else red
    sheet.cell(row=row_index, column=6, value=" | ".join(result.get("failures", [])))
    sheet.cell(row=row_index, column=7, value=" | ".join(result.get("kinds", [])))
    sheet.cell(row=row_index, column=8, value=" | ".join(result.get("reasons", [])))

  autosize_columns(sheet)


def build_benchmark_sheet(workbook, title, summary, rows, anchor_chart):
  sheet = workbook.create_sheet(title)
  sheet["A1"] = f"{title} Summary"
  sheet["A1"].font = Font(size=14, bold=True)

  metrics = derive_metrics(summary)

  items = [
    ("Total", summary["total"]),
    ("Malicious", summary["malicious"]),
    ("Benign", summary["benign"]),
    ("F1 (malicious)", metrics["f1"]),
    ("Recall (TPR)", metrics["recall"]),
    ("Precision (PPV)", metrics["precision"]),
    ("FPR", metrics["fpr"]),
    ("FNR", metrics["fnr"]),
    ("Specificity (TNR)", metrics["specificity"]),
    ("Balanced Accuracy", metrics["balanced_accuracy"]),
    ("MCC", metrics["mcc"]),
    ("Errors per 100", metrics["errors_per_100"]),
    ("Accuracy (secondary)", metrics["accuracy"]),
  ]
  for idx, (name, value) in enumerate(items, start=3):
    sheet.cell(row=idx, column=1, value=name).font = Font(bold=True)
    sheet.cell(row=idx, column=2, value=value)

  sheet["D3"] = "TP"
  sheet["E3"] = summary["confusion"]["tp"]
  sheet["D4"] = "TN"
  sheet["E4"] = summary["confusion"]["tn"]
  sheet["D5"] = "FP"
  sheet["E5"] = summary["confusion"]["fp"]
  sheet["D6"] = "FN"
  sheet["E6"] = summary["confusion"]["fn"]

  for row in range(3, 7):
    sheet.cell(row=row, column=4).font = Font(bold=True)

  chart = BarChart()
  chart.title = "Confusion Matrix"
  chart.y_axis.title = "Count"
  chart.x_axis.title = "Type"
  data = Reference(sheet, min_col=5, min_row=3, max_row=6)
  labels = Reference(sheet, min_col=4, min_row=3, max_row=6)
  chart.add_data(data, titles_from_data=False)
  chart.set_categories(labels)
  chart.height = 7
  chart.width = 9
  sheet.add_chart(chart, anchor_chart)

  top_errors = summarize_error_reasons(rows).most_common(15)
  sheet["A12"] = "Top error reasons"
  sheet["A12"].font = Font(bold=True)
  for idx, (reason, count) in enumerate(top_errors, start=13):
    sheet.cell(row=idx, column=1, value=reason)
    sheet.cell(row=idx, column=2, value=count)

  sheet["A30"] = "Sample error rows"
  sheet["A30"].font = Font(bold=True)
  sample_headers = ["url", "actualLabel", "predictedVerdict", "offlineScore", "mlRiskPercent", "reasons"]
  for col, header in enumerate(sample_headers, start=1):
    cell = sheet.cell(row=31, column=col, value=header)
    cell.font = Font(bold=True, color="FFFFFF")
    cell.fill = PatternFill("solid", fgColor="4F81BD")

  error_rows = [row for row in rows if str(row.get("error", "0")) == "1"][:80]
  for row_idx, row in enumerate(error_rows, start=32):
    for col_idx, key in enumerate(sample_headers, start=1):
      sheet.cell(row=row_idx, column=col_idx, value=row.get(key, ""))

  autosize_columns(sheet, max_width=70)


def main():
  unit_path = pick_file(["offline-unit-report.json"])
  openphish_summary_path = pick_file([
    "offline-benchmark-10k-summary-openphish-prod-10k.json",
    "offline-benchmark-10k-summary-openphish-tuned.json",
    "offline-benchmark-10k-summary-openphish.json",
  ])
  mixed_summary_path = pick_file([
    "offline-benchmark-10k-summary-mixed-tuned.json",
    "offline-benchmark-10k-summary-mixed.json",
  ])
  openphish_csv_path = pick_file([
    "offline-benchmark-10k-results-openphish-prod-10k.csv",
    "offline-benchmark-10k-results-openphish-tuned.csv",
    "offline-benchmark-10k-results-openphish.csv",
  ])
  mixed_csv_path = pick_file([
    "offline-benchmark-10k-results-mixed-tuned.csv",
    "offline-benchmark-10k-results-mixed.csv",
  ])

  unit_report = load_json(unit_path)
  openphish_summary = load_json(openphish_summary_path)
  mixed_summary = load_json(mixed_summary_path)
  openphish_rows = load_csv_rows(openphish_csv_path)
  mixed_rows = load_csv_rows(mixed_csv_path)

  workbook = Workbook()
  workbook.remove(workbook.active)

  build_overview_sheet(workbook, unit_report, openphish_summary, mixed_summary)
  build_unit_sheet(workbook, unit_report)
  build_benchmark_sheet(workbook, "Benchmark_OpenPhish", openphish_summary, openphish_rows, "G3")
  build_benchmark_sheet(workbook, "Benchmark_Mixed", mixed_summary, mixed_rows, "G3")

  output_path = REPORTS_DIR / "SafeQR_Test_Report.xlsx"
  workbook.save(output_path)
  print(f"[xlsx] report={output_path}")


if __name__ == "__main__":
  main()
