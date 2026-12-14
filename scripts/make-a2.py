"""Build the printable A2 project sheet from measured validation results."""

import argparse
import html
import json
from pathlib import Path

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A2
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph


WIDTH, HEIGHT = A2
MARGIN = 55
FULL = WIDTH - 2 * MARGIN
INK = "#17273A"
MUTED = "#4B6377"
TEAL = "#006A64"
PALE = "#EAF5F2"
NAVY = "#13283E"
LINE = "#D6E1E6"
WHITE = "#FFFFFF"
AMBER = "#7A4A17"
GITHUB = "https://github.com/amritraj7237/bpfcheck"


def color(value):
    return HexColor(value)


def rectangle(page, x, top, width, height, fill, stroke=None, radius=12):
    page.setFillColor(color(fill))
    if stroke:
        page.setStrokeColor(color(stroke))
        page.setLineWidth(1)
    page.roundRect(x, HEIGHT - top - height, width, height, radius, fill=1, stroke=bool(stroke))


def text(page, content, x, top, size, ink=INK, font="Helvetica"):
    page.setFont(font, size)
    page.setFillColor(color(ink))
    page.drawString(x, HEIGHT - top - size, content)


def paragraph(page, content, x, top, width, size=17, ink=MUTED):
    style = ParagraphStyle("sheet", fontName="Helvetica", fontSize=size, leading=size * 1.34, textColor=color(ink))
    block = Paragraph(html.escape(content), style)
    _, height = block.wrap(width, 200)
    block.drawOn(page, x, HEIGHT - top - height)
    return height


def section(page, title, x, top):
    text(page, title, x, top, 27, INK, "Helvetica-Bold")


def line(page, x1, x2, top):
    page.setStrokeColor(color(LINE))
    page.setLineWidth(1)
    page.line(x1, HEIGHT - top, x2, HEIGHT - top)


def header(page):
    rectangle(page, MARGIN, 49, FULL, 231, NAVY, radius=20)
    text(page, "SYSTEMS PROGRAMMING  /  eBPF STATIC ANALYSIS", MARGIN + 31, 78, 17, "#9DE0D2", "Helvetica-Bold")
    text(page, "bpfcheck", MARGIN + 28, 104, 82, WHITE, "Helvetica-Bold")
    paragraph(page, "Predict verifier rejections before loading a BPF program, and explain the instruction path that led to the result.",
              MARGIN + 34, 200, 795, 23, "#E0ECF3")
    rectangle(page, WIDTH - MARGIN - 192, 83, 160, 76, "#255063", radius=10)
    text(page, "A2 PROJECT SHEET", WIDTH - MARGIN - 176, 101, 14, WHITE, "Helvetica-Bold")
    text(page, "420 x 594 mm", WIDTH - MARGIN - 176, 125, 17, "#BFE6DE")


def flow(page):
    section(page, "From an ELF object to an explanation", MARGIN, 304)
    cards = [
        ("01  Input", "Compiled BPF ELF", "Choose a program and profile. Target BTF resolves CO-RE relocations and supported kfuncs."),
        ("02  Decode", "Instructions + CFG", "Decode raw instruction slots, record basic blocks, and validate jump targets."),
        ("03  Analyze", "Abstract verifier", "Track scalar bounds, call frames, packets, map aliases, and live references across paths."),
        ("04  Report", "Verdict + path", "Show the rule, failing instruction, execution path, and a kernel-style explanation."),
    ]
    gap = 16
    cell = (FULL - gap * 3) / 4
    for index, (label, title, detail) in enumerate(cards):
        x = MARGIN + index * (cell + gap)
        rectangle(page, x, 351, cell, 158, PALE)
        text(page, label, x + 16, 365, 15, TEAL, "Helvetica-Bold")
        text(page, title, x + 16, 392, 21, INK, "Helvetica-Bold")
        paragraph(page, detail, x + 16, 426, cell - 32, 15)


def demo(page, x, width):
    section(page, "Read a rejection", x, 540)
    paragraph(page, "A map lookup can return NULL. The checker identifies the first path that uses the returned pointer without a check.",
              x, 579, width, 17)
    rectangle(page, x, 645, width, 151, NAVY)
    example = [
        "bad_r005: REJECT (R005)",
        "call bpf_map_lookup_elem",
        "R0 = map_value_or_null(counts)",
        "load *(u64 *)(R0 + 0)   <- may be NULL",
        "Check R0 before dereferencing it.",
    ]
    for index, entry in enumerate(example):
        text(page, entry, x + 19, 662 + index * 23, 16, "#A5E5D3" if index == 0 else WHITE, "Courier")
    section(page, "What the checker tracks", x, 819)
    details = [
        ("Registers and stack", "Track types and byte initialization across static calls and helper callbacks. Check atomic reads and writes."),
        ("Ranges and pointers", "Prove helper buffer and packet bounds and check nullable aliases before access."),
        ("References and paths", "Track ring-buffer and task references until release. Check branch refinements and bounded loops."),
    ]
    for index, (title, detail) in enumerate(details):
        row = 863 + index * 79
        text(page, title, x, row, 17, TEAL, "Helvetica-Bold")
        paragraph(page, detail, x, row + 23, width, 15)


def stages(page, evidence, x, width):
    section(page, "PDF acceptance checks", x, 540)
    headings = [
        "ELF, disassembly and basic blocks",
        "Registers, stack and control flow",
        "Maps, helpers and NULL checks",
        "Ranges, packets, loops and pruning",
        "Explanations, JSON, SARIF and Action",
        "Kernel profiles, BTF and CO-RE",
    ]
    defaults = [
        "Compare 10 disassemblies with llvm-objdump.",
        "Verify register, stack and control-flow cases.",
        "Run at least 30 golden cases and the Linux differential test.",
        "Compare at least 100 programs at 95% agreement.",
        "Validate the SARIF source location and confirm the Code Scanning alert.",
        "Boot Linux 5.15, 6.1 and 6.8 and test each profile.",
    ]
    rows = evidence.get("phases", {})
    for index, heading in enumerate(headings):
        top = 589 + 78 * index
        entry = rows.get(str(index), {})
        status = entry.get("status", "Pending")
        background = PALE if status == "Verified" else "#F4F5F6"
        rectangle(page, x, top, width, 68, background, radius=8)
        text(page, str(index), x + 13, top + 10, 23, TEAL, "Helvetica-Bold")
        text(page, heading, x + 47, top + 9, 16, INK, "Helvetica-Bold")
        paragraph(page, status + " - " + entry.get("detail", defaults[index]), x + 47, top + 34, width - 63, 13)
        if entry.get("alert"):
            page.linkURL(entry["alert"], (x, HEIGHT - top - 68, x + width, HEIGHT - top), relative=0)


def results(page, evidence):
    top = 1108
    section(page, "Linux verifier agreement", MARGIN, top)
    paragraph(page, "Each corpus column shows matching verdicts over paired decisions. Complete counts and explanations are in the validation record.",
              MARGIN, top + 39, FULL, 16)
    columns = [0, 296, 425, 557, 698, 850, 983]
    titles = ["Linux kernel", "Synthetic", "C fixtures", "cilium/ebpf", "libbpf-bootstrap", "False accepts", "False rejects"]
    for offset, title in zip(columns, titles):
        text(page, title, MARGIN + offset, top + 77, 14, TEAL, "Helvetica-Bold")
    line(page, MARGIN, WIDTH - MARGIN, top + 102)
    for index, row in enumerate(evidence.get("kernel_results", [])):
        location = top + 116 + index * 33
        counts = row["sources"]
        fields = [row["kernel"]]
        for name in ("synthetic", "golden", "cilium/ebpf", "libbpf-bootstrap"):
            suite = counts[name]
            fields.append(f'{suite["matched"]}/{suite["compared"]}')
        fields.extend(str(sum(suite[key] for suite in counts.values())) for key in ("false_accepts", "false_rejects"))
        for offset, field in zip(columns, fields):
            text(page, field, MARGIN + offset, location, 15, INK)
        line(page, MARGIN, WIDTH - MARGIN, location + 25)
    if not evidence.get("kernel_results"):
        text(page, "No kernel comparison report is attached to this edition.", MARGIN, top + 121, 16, AMBER)
    else:
        host = evidence["kernel_results"][0]["sources"]
        cilium, bootstrap = (host[name] for name in ("cilium/ebpf", "libbpf-bootstrap"))
        coverage = "Host checker unsupported: " + ", ".join(
            f"{suite['checker_unsupported']}/{suite['total']} {name}"
            for name, suite in (("cilium/ebpf", cilium), ("libbpf-bootstrap", bootstrap))
        ) + "."
        paragraph(page, coverage, MARGIN, top + 254, FULL, 13)
        if evidence.get("remaining_disagreements"):
            paragraph(page, "See the validation record for each verdict disagreement and its kernel trace.",
                      MARGIN, top + 274, FULL, 13)


def footer(page, evidence):
    top = 1434
    rectangle(page, MARGIN, top, FULL, 147, PALE)
    text(page, "Run the demo", MARGIN + 20, top + 15, 19, TEAL, "Helvetica-Bold")
    for offset, command in enumerate((
            "go build -o bpfcheck ./cmd/bpfcheck",
            "./bpfcheck testdata/uninitialized.o -explain",
            "go test ./...")):
        text(page, command, MARGIN + 20, top + 47 + offset * 23, 16, INK, "Courier")
    x = MARGIN + FULL * 0.56
    text(page, "Read the code and contribute", x, top + 15, 19, TEAL, "Helvetica-Bold")
    paragraph(page, "README covers setup and use. CONTRIBUTING.md maps the source packages and describes how to reproduce a verdict and submit a change.",
              x, top + 48, FULL * 0.41, 15)
    text(page, "github.com/amritraj7237/bpfcheck", MARGIN, 1602, 17, TEAL, "Helvetica-Bold")
    page.linkURL(GITHUB, (MARGIN, HEIGHT - 1630, MARGIN + 320, HEIGHT - 1598), relative=0)
    if evidence.get("run"):
        x = WIDTH - MARGIN - 180
        text(page, "GitHub Actions evidence", x, 1602, 15, TEAL, "Helvetica-Bold")
        page.linkURL(evidence["run"], (x, HEIGHT - 1630, WIDTH - MARGIN, HEIGHT - 1598), relative=0)


def generate(output, evidence):
    output.parent.mkdir(parents=True, exist_ok=True)
    page = canvas.Canvas(str(output), pagesize=A2, pageCompression=1, invariant=1)
    page.setTitle("bpfcheck | A2 project and verification sheet")
    page.setSubject("eBPF userspace verifier, phase acceptance and Linux comparisons")
    header(page)
    flow(page)
    width = (FULL - 51) / 2
    demo(page, MARGIN, width)
    stages(page, evidence, MARGIN + width + 51, width)
    results(page, evidence)
    footer(page, evidence)
    page.showPage()
    page.save()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--output", default=Path("docs/bpfcheck-a2.pdf"), type=Path)
    arguments = parser.parse_args()
    evidence = json.loads(arguments.evidence.read_text(encoding="utf-8")) if arguments.evidence else {}
    generate(arguments.output, evidence)


if __name__ == "__main__":
    main()
