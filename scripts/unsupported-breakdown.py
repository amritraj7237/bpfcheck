"""Summarize unpaired cases and verdict mismatches from a full kernel matrix."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re


def checker_group(reason):
    if "only little-endian" in reason or "BigEndian against LittleEndian" in reason:
        return "Big-endian object with a little-endian target"
    if reason.startswith("program type UnspecifiedProgram") or "no BPF program entry points" in reason:
        return "Object or symbol without a loadable program entry point"
    if match := re.match(r"program type (\w+)", reason):
        return f"Unmodeled {match[1]} program type"
    if match := re.match(r"helper (\S+) is outside", reason):
        return f"Unmodeled helper {match[1]}"
    if reason.startswith("ELF input:"):
        return "ELF loader could not construct a program"
    if "function addresses" in reason or "indirect call" in reason or "callback" in reason:
        return "Function pointer, callback or indirect call"
    if reason.startswith("subprogram ") and "is unresolved" in reason:
        return "Unresolved subprogram relocation"
    if reason.startswith("kfunc "):
        return "Unresolved or unmodeled kfunc"
    if reason.startswith("CO-RE"):
        return "CO-RE relocation did not resolve"
    if reason.startswith("map relocation"):
        return "Unresolved map relocation"
    if match := re.match(r"memory mode (\w+)", reason):
        return f"Unmodeled memory mode {match[1]}"
    return reason


def kernel_group(log):
    if "can't load BigEndian program on LittleEndian" in log:
        return "Big-endian object on a little-endian guest or host"
    if "unspecified type" in log or "no BPF program entry points" in log:
        return "Object or symbol without a loadable program entry point"
    if "unsatisfied program reference" in log:
        return "Unresolved subprogram relocation"
    if "attach " in log or "struct_ops kern type" in log:
        return "Attach target or kernel program type unavailable"
    if "kfuncs:" in log or "kfunc " in log:
        return "Kfunc missing or incompatible with the target"
    if ("no specification for map" in log or "create map " in log
            or log.startswith(("resolve ELF dependencies:", "resolve initialized program array:"))):
        return "Kernel harness could not prepare a map"
    if "load BTF maps" in log or "load programs:" in log or "ELF" in log:
        return "ELF loader could not construct a program"
    return log.splitlines()[0] if log else "Kernel load failed without a diagnostic"


def code_cell(value):
    return "`" + value.replace("`", "'").replace("|", "&#124;") + "`" if value else "—"


def load_reports(args):
    reports = []
    for name in ("host-differential", "kernel-5.15", "kernel-6.1", "kernel-6.8"):
        matches = list((args.artifacts / name).glob("*.json"))
        if len(matches) != 1:
            raise SystemExit(f"Expected one report in {args.artifacts / name}")
        reports.append(json.loads(matches[0].read_text(encoding="utf-8-sig")))
    return reports


def kernel_names(kernels, observed):
    if set(kernels) == set(observed):
        return "All measured kernels"
    return ", ".join(kernel for kernel in kernels if kernel in observed)


def sections(reports):
    unsupported, unavailable, disagreements = (defaultdict(lambda: defaultdict(set)) for _ in range(3))
    for report in reports:
        for item in report["observations"]:
            checker = item["checker"]
            verdict = item["kernel_verdict"]
            key = item["source"], item["name"], checker.get("section", "")
            log = item.get("kernel_log", "")
            if verdict == "UNAVAILABLE":
                unavailable[kernel_group(log)][(*key, log)].add(report["kernel"])
            if checker["verdict"] == "UNSUPPORTED":
                reason = checker["reason"]
                unsupported[checker_group(reason)][(*key, reason)].add(report["kernel"])
            elif verdict not in ("UNAVAILABLE", checker["verdict"]):
                rule = checker.get("rule", "")
                outcome = f'{checker["verdict"]} vs {verdict}'
                reason = f'{checker["reason"]} / kernel log: {" / ".join(log.splitlines()[-5:])}'
                disagreements[f"{rule} {outcome}".strip()][(*key, reason)].add(report["kernel"])
    return unsupported, disagreements, unavailable


def write_groups(lines, title, groups, kernels):
    def rank(group):
        label, cases = group
        return -len({(source, name) for source, name, _, _ in cases}), label

    lines.extend([f"## {title}", "", "| First reported blocker | Distinct cases by corpus |", "| --- | --- |"])
    ordered = sorted(groups.items(), key=rank)
    for label, cases in ordered:
        counts = Counter(source for source, _ in {(source, name) for source, name, _, _ in cases})
        lines.append(f"| {label.replace('|', '&#124;')} | " + ", ".join(f"{source} {count}" for source, count in sorted(counts.items())) + " |")
    for label, cases in ordered:
        lines.extend(["", f"### {label}", "", "| Corpus | Object and program | Section | Kernel | Diagnostic |", "| --- | --- | --- | --- | --- |"])
        for (source, name, section, reason), observed in sorted(cases.items()):
            diagnostic = " / ".join(reason.splitlines())
            lines.append(f"| {source} | {code_cell(name)} | {code_cell(section)} | {kernel_names(kernels, observed)} | {code_cell(diagnostic)} |")
    lines.append("")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("run_url")
    parser.add_argument("--output", type=Path, default=Path("docs/unsupported-breakdown.md"))
    args = parser.parse_args()
    reports = load_reports(args)
    kernels = [report["kernel"] for report in reports]
    lines = [
        "# Differential gaps", "",
        f"Full host and guest results from the [GitHub Actions run]({args.run_url}).", "",
        "Groups are ordered by the number of distinct cases with that first reported blocker. A later blocker can still appear after the first one is fixed.",
        "The two unpaired-result columns can overlap. A dash in the section column means that the report contained no section name.", "",
        "| Linux | Corpus | Total | Checker unsupported | Kernel unavailable | False accepts | False rejects |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    fields = ("total", "checker_unsupported", "kernel_unavailable", "false_accepts", "false_rejects")
    for report in reports:
        for source, stats in sorted(report["sources"].items()):
            lines.append(f"| {report['kernel']} | {source} | " + " | ".join(str(stats[field]) for field in fields) + " |")
    lines.append("")
    for title, groups in zip(("Checker unsupported", "Verdict disagreements", "Kernel unavailable"), sections(reports)):
        write_groups(lines, title, groups, kernels)
    args.output.write_text("\n".join(lines), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
