"""Формирование PDF-протоколов лабораторных исследований."""

from __future__ import annotations

import io
from dataclasses import dataclass
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.clock import format_date, format_datetime

FONT_NAME = "AppSans"
FONT_BOLD = "AppSans-Bold"

ACCENT = colors.HexColor("#0F4C5C")
ACCENT_LIGHT = colors.HexColor("#E6F2F4")
DANGER = colors.HexColor("#B42318")
DANGER_BG = colors.HexColor("#FDECEC")
MUTED = colors.HexColor("#5B6B73")
GRID = colors.HexColor("#C9D6DB")

FLAG_LABELS = {
    "low": "понижен",
    "high": "повышен",
    "normal": "норма",
    "unknown": "—",
}


@dataclass(frozen=True, slots=True)
class PdfTestRow:
    name: str
    value: str
    unit: str
    reference: str
    flag: str = "unknown"


@dataclass(frozen=True, slots=True)
class PdfReportData:
    report_id: str
    order_public_id: str
    issued_at: datetime
    patient_name: str
    patient_birth: date | None
    patient_sex: str | None
    policy_number: str | None
    doctor_name: str
    doctor_specialization: str
    tests: tuple[PdfTestRow, ...]
    conclusion: str
    verification_code: str
    lab_name: str
    lab_address: str
    lab_phone: str
    lab_email: str


@lru_cache(maxsize=4)
def register_fonts(fonts_dir: str) -> None:
    """Регистрирует DejaVu Sans (поддерживает кириллицу) один раз на процесс."""
    directory = Path(fonts_dir)
    regular = directory / "DejaVuSans.ttf"
    bold = directory / "DejaVuSans-Bold.ttf"
    if not regular.is_file() or not bold.is_file():
        raise FileNotFoundError(
            f"Не найдены шрифты DejaVu Sans в каталоге {directory}. "
            "Они нужны для корректного вывода кириллицы в PDF."
        )
    pdfmetrics.registerFont(TTFont(FONT_NAME, str(regular)))
    pdfmetrics.registerFont(TTFont(FONT_BOLD, str(bold)))
    pdfmetrics.registerFontFamily(
        FONT_NAME, normal=FONT_NAME, bold=FONT_BOLD, italic=FONT_NAME, boldItalic=FONT_BOLD
    )


def _styles() -> dict[str, ParagraphStyle]:
    return {
        "lab": ParagraphStyle(
            "lab",
            fontName=FONT_BOLD,
            fontSize=14,
            leading=17,
            textColor=ACCENT,
            alignment=TA_LEFT,
        ),
        "lab_contacts": ParagraphStyle(
            "lab_contacts",
            fontName=FONT_NAME,
            fontSize=7.5,
            leading=10,
            textColor=MUTED,
            alignment=TA_LEFT,
        ),
        "title": ParagraphStyle(
            "title",
            fontName=FONT_BOLD,
            fontSize=13,
            leading=16,
            alignment=TA_CENTER,
            textColor=colors.black,
            spaceBefore=6,
            spaceAfter=2,
        ),
        "subtitle": ParagraphStyle(
            "subtitle",
            fontName=FONT_NAME,
            fontSize=8.5,
            leading=11,
            alignment=TA_CENTER,
            textColor=MUTED,
        ),
        "section": ParagraphStyle(
            "section",
            fontName=FONT_BOLD,
            fontSize=9,
            leading=12,
            textColor=ACCENT,
            spaceBefore=8,
            spaceAfter=4,
        ),
        "cell": ParagraphStyle("cell", fontName=FONT_NAME, fontSize=8, leading=10.5),
        "cell_bold": ParagraphStyle(
            "cell_bold", fontName=FONT_BOLD, fontSize=8, leading=10.5
        ),
        "head": ParagraphStyle(
            "head",
            fontName=FONT_BOLD,
            fontSize=7.8,
            leading=10,
            textColor=colors.white,
        ),
        "small": ParagraphStyle(
            "small", fontName=FONT_NAME, fontSize=7, leading=9, textColor=MUTED
        ),
        "conclusion": ParagraphStyle(
            "conclusion", fontName=FONT_NAME, fontSize=8.6, leading=12
        ),
    }


class _FooterCanvas(pdf_canvas.Canvas):
    """Двухпроходный canvas: подставляет «стр. X из Y» в колонтитул."""

    def __init__(self, *args, footer_data: dict | None = None, **kwargs):
        self._footer_data = footer_data or {}
        self._saved_page_states: list[dict] = []
        super().__init__(*args, **kwargs)

    def showPage(self) -> None:  # noqa: N802 - API reportlab
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            _draw_footer(self, total, self._footer_data)
            super().showPage()
        super().save()


def _draw_footer(c: pdf_canvas.Canvas, total_pages: int, data: dict) -> None:
    width, _height = A4
    c.saveState()
    c.setStrokeColor(GRID)
    c.setLineWidth(0.5)
    c.line(18 * mm, 17 * mm, width - 18 * mm, 17 * mm)
    c.setFont(FONT_NAME, 6.6)
    c.setFillColor(MUTED)
    c.drawString(18 * mm, 12.5 * mm, data.get("lab_line", ""))
    c.drawString(
        18 * mm,
        8.5 * mm,
        f"Документ {data.get('report_id', '')} · код подлинности {data.get('code', '')}",
    )
    c.drawRightString(width - 18 * mm, 12.5 * mm, f"стр. {c.getPageNumber()} из {total_pages}")
    c.drawRightString(
        width - 18 * mm,
        8.5 * mm,
        "Проверка подлинности: раздел «Проверить документ» на сайте лаборатории",
    )
    c.restoreState()


def _header(style: dict, data: PdfReportData) -> list:
    lab_block = [
        Paragraph(data.lab_name, style["lab"]),
        Paragraph(
            f"{data.lab_address}<br/>{data.lab_phone} · {data.lab_email}",
            style["lab_contacts"],
        ),
    ]
    return [
        Table(
            [[lab_block, Paragraph("ЛАБОРАТОРНЫЙ ПРОТОКОЛ", style["lab_contacts"])]],
            colWidths=[120 * mm, 54 * mm],
            style=TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ALIGN", (1, 0), (1, 0), "RIGHT"),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ]
            ),
        ),
        Spacer(1, 3 * mm),
        Table(
            [[""]],
            colWidths=[174 * mm],
            rowHeights=[1.2],
            style=TableStyle([("BACKGROUND", (0, 0), (-1, -1), ACCENT)]),
        ),
        Spacer(1, 5 * mm),
    ]


def _patient_block(style: dict, data: PdfReportData) -> Table:
    sex = {"m": "мужской", "f": "женский"}.get(data.patient_sex or "", "—")
    rows = [
        [
            Paragraph("Пациент", style["cell_bold"]),
            Paragraph(data.patient_name, style["cell"]),
            Paragraph("Номер заказа", style["cell_bold"]),
            Paragraph(data.order_public_id, style["cell"]),
        ],
        [
            Paragraph("Дата рождения", style["cell_bold"]),
            Paragraph(format_date(data.patient_birth), style["cell"]),
            Paragraph("Пол", style["cell_bold"]),
            Paragraph(sex, style["cell"]),
        ],
        [
            Paragraph("Номер полиса", style["cell_bold"]),
            Paragraph(data.policy_number or "—", style["cell"]),
            Paragraph("Дата выдачи", style["cell_bold"]),
            Paragraph(format_datetime(data.issued_at), style["cell"]),
        ],
    ]
    return Table(
        rows,
        colWidths=[27 * mm, 60 * mm, 27 * mm, 60 * mm],
        style=TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), ACCENT_LIGHT),
                ("BACKGROUND", (2, 0), (2, -1), ACCENT_LIGHT),
                ("GRID", (0, 0), (-1, -1), 0.4, GRID),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        ),
    )


def _results_table(style: dict, data: PdfReportData) -> Table:
    head = [
        Paragraph("№", style["head"]),
        Paragraph("Показатель", style["head"]),
        Paragraph("Результат", style["head"]),
        Paragraph("Ед. изм.", style["head"]),
        Paragraph("Референсный интервал", style["head"]),
        Paragraph("Оценка", style["head"]),
    ]
    rows: list[list] = [head]
    commands: list[tuple] = [
        ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (0, 0), (0, -1), "CENTER"),
        ("ALIGN", (2, 1), (2, -1), "CENTER"),
        ("ALIGN", (3, 1), (3, -1), "CENTER"),
        ("ALIGN", (5, 1), (5, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if not data.tests:
        rows.append(
            [
                Paragraph("", style["cell"]),
                Paragraph("Показатели не указаны", style["cell"]),
                "", "", "", "",
            ]
        )
    for index, test in enumerate(data.tests, start=1):
        label = FLAG_LABELS.get(test.flag, "—")
        value_style = style["cell_bold"] if test.flag in {"low", "high"} else style["cell"]
        rows.append(
            [
                Paragraph(str(index), style["cell"]),
                Paragraph(test.name, style["cell"]),
                Paragraph(test.value, value_style),
                Paragraph(test.unit or "—", style["cell"]),
                Paragraph(test.reference, style["cell"]),
                Paragraph(label, style["cell"]),
            ]
        )
        if test.flag in {"low", "high"}:
            commands.append(("BACKGROUND", (0, index), (-1, index), DANGER_BG))
            commands.append(("TEXTCOLOR", (2, index), (2, index), DANGER))

    return Table(
        rows,
        colWidths=[9 * mm, 52 * mm, 26 * mm, 19 * mm, 39 * mm, 29 * mm],
        repeatRows=1,
        style=TableStyle(commands),
    )


def _signature_block(style: dict, data: PdfReportData) -> Table:
    left = [
        Paragraph("Врач лабораторной диагностики", style["small"]),
        Spacer(1, 6 * mm),
        Paragraph(f"<b>{data.doctor_name}</b>", style["cell"]),
        Paragraph(data.doctor_specialization or "", style["small"]),
    ]
    right = [
        Paragraph("Подпись", style["small"]),
        Spacer(1, 6 * mm),
        Paragraph("_________________________", style["cell"]),
        Paragraph("М.П.", style["small"]),
    ]
    return Table(
        [[left, right]],
        colWidths=[110 * mm, 64 * mm],
        style=TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ]
        ),
    )


def render_report_pdf(data: PdfReportData, fonts_dir: Path | str) -> bytes:
    """Формирует PDF и возвращает его содержимое в виде bytes."""
    register_fonts(str(fonts_dir))
    style = _styles()
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=24 * mm,
        title=f"Протокол лабораторного исследования {data.order_public_id}",
        author=data.lab_name,
        subject="Результаты лабораторного исследования",
        creator="LabSecure IS (course project)",
        invariant=1,
    )

    story: list = []
    story.extend(_header(style, data))
    story.append(Paragraph("ПРОТОКОЛ ЛАБОРАТОРНОГО ИССЛЕДОВАНИЯ", style["title"]))
    story.append(
        Paragraph(
            f"Заказ {data.order_public_id} · сформирован {format_datetime(data.issued_at)}",
            style["subtitle"],
        )
    )
    story.append(Spacer(1, 5 * mm))
    story.append(_patient_block(style, data))
    story.append(Paragraph("Результаты исследований", style["section"]))
    story.append(_results_table(style, data))
    story.append(Spacer(1, 4 * mm))
    story.append(
        KeepTogether(
            [
                Paragraph("Заключение", style["section"]),
                Paragraph(data.conclusion or "Без особенностей.", style["conclusion"]),
            ]
        )
    )
    story.append(Spacer(1, 10 * mm))
    story.append(_signature_block(style, data))
    story.append(Spacer(1, 8 * mm))
    story.append(
        Paragraph(
            "Документ сформирован автоматически в защищённой информационной системе "
            "лаборатории. Целостность файла контролируется по SHA-256 и HMAC-подписи "
            "при каждом скачивании: любое изменение файла будет обнаружено. "
            "Подлинность документа можно проверить по коду, указанному в нижнем "
            "колонтитуле.",
            style["small"],
        )
    )

    footer_data = {
        "report_id": data.report_id,
        "code": data.verification_code,
        "lab_line": f"{data.lab_name} · {data.lab_phone} · {data.lab_email}",
    }

    def _make_canvas(*args, **kwargs):
        return _FooterCanvas(*args, footer_data=footer_data, **kwargs)

    doc.build(story, canvasmaker=_make_canvas)
    return buffer.getvalue()
