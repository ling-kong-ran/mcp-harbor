"""Native MCP Harbor console. No HTTP management endpoint or browser in this process."""
import atexit
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace

from PySide6.QtCore import Qt, QThread, Signal, QTimer, QByteArray, QRectF, QSize
from PySide6.QtGui import QFontDatabase, QIcon, QPixmap, QPainter, QFont
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QApplication, QWidget, QFrame, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
    QButtonGroup, QComboBox, QSpinBox, QAbstractSpinBox, QVBoxLayout, QHBoxLayout,
    QStackedWidget, QScrollArea, QSizePolicy, QFileDialog, QMessageBox, QCheckBox,
)
import bundle
from orca import Toolkit, OrcaError

sys.path.insert(0, str(bundle.ROOT/'services/mcp-gateway'))
import gateway
import policy
import updates

DEFAULT_SAMPLE_JSON = (
    '{\n'
    '  "status": "ready", "count": 3,\n'
    '  "deviceName": "test-device",\n'
    '  "ip": "192.0.2.1", "dnsServers": ["resolver.example"]\n'
    '}'
)

# ---------------------------------------------------------------------------
# Design tokens. Shared identically with services/mcp-gateway/index.html.
# ---------------------------------------------------------------------------
LIGHT = dict(
    bg='#F4F6F9', surface='#FFFFFF', subtle='#F8FAFC', hover='#F1F5F9',
    border='#E2E8F0', border_soft='#EEF2F6', border_strong='#CBD5E1',
    text='#0F172A', text2='#475569', muted='#64748B',
    accent='#2563EB', accent_hover='#1D4ED8', accent_soft='#EFF6FF', accent_border='#BFDBFE',
    ok='#059669', ok_bg='#ECFDF5', ok_border='#A7F3D0',
    warn='#D97706', warn_bg='#FFFBEB', warn_border='#FDE68A',
    danger='#E11D48', danger_bg='#FFF1F2', danger_border='#FECDD3',
    seg_track='#EEF2F6', on_accent='#FFFFFF', on_warn='#FFFFFF',
    scroll='#CBD5E1', scroll_hover='#94A3B8',
)
DARK = dict(
    bg='#0D1117', surface='#161B22', subtle='#1C2128', hover='#1F2630',
    border='#262C36', border_soft='#21262D', border_strong='#3A4250',
    text='#F0F6FC', text2='#C9D1D9', muted='#8B949E',
    accent='#3B82F6', accent_hover='#2563EB', accent_soft='#14233F', accent_border='#1E3A8A',
    ok='#10B981', ok_bg='#0F2A22', ok_border='#14532D',
    warn='#F59E0B', warn_bg='#2A2110', warn_border='#5B4310',
    danger='#F87171', danger_bg='#2D1517', danger_border='#5C2328',
    seg_track='#0F141B', on_accent='#FFFFFF', on_warn='#1A1203',
    scroll='#3A4250', scroll_hover='#556070',
)
THEMES = {'light': LIGHT, 'dark': DARK}
T = dict(LIGHT, arrow='')

QSS = """
QWidget { background: @bg; color: @text; font-size: 13px; }
QWidget#root { background: @bg; }
QLabel { background: transparent; }
QWidget#insetRow, QWidget#page, SegmentedControl { background: transparent; }
QScrollArea { background: transparent; border: none; }
QScrollArea > QWidget { background: transparent; }
QScrollArea > QWidget > QWidget { background: transparent; }

QFrame#sidebar { background: @surface; border: none; border-right: 1px solid @border; }
QFrame#sideCard { background: @subtle; border: 1px solid @border; border-radius: 10px; }
QFrame#toolbar { background: @surface; border: none; border-bottom: 1px solid @border; }
QFrame#card { background: @surface; border: 1px solid @border; border-radius: 10px; }
QFrame#statCard { background: @surface; border: 1px solid @border; border-radius: 10px; }
QFrame#subBar { background: @subtle; border: none; }
QFrame#cardFoot { background: @subtle; border: none; border-bottom-left-radius: 9px; border-bottom-right-radius: 9px; }
QFrame#hairline { background: @border_soft; border: none; max-height: 1px; min-height: 1px; }
QFrame#vHairline { background: @border; border: none; max-width: 1px; min-width: 1px; }

QLabel#pageTitle { font-size: 16px; font-weight: 600; }
QLabel#crumb { color: @muted; font-size: 13px; }
QLabel#brand { font-size: 15px; font-weight: 700; }
QLabel#brandSub, QLabel#foot, QLabel#footSub { color: @muted; font-size: 11px; }
QLabel#navHead { color: @muted; font-size: 11px; font-weight: 600; padding-left: 10px; }
QLabel#sideTitle { color: @text; font-size: 12px; font-weight: 600; }
QLabel#sideIp { color: @text2; font-size: 12px; }
QLabel#cardTitle { font-size: 14px; font-weight: 600; }
QLabel#rowTitle { font-size: 13px; font-weight: 600; }
QLabel#rowSub, QLabel#muted, QLabel#counts { color: @muted; font-size: 12px; }
QLabel#rowValue { color: @text2; font-size: 13px; }
QLabel#title { font-size: 17px; font-weight: 600; }
QLabel#toolName { font-size: 13px; font-weight: 600; }
QLabel#statLabel { color: @muted; font-size: 12px; }
QLabel#statValue { font-size: 20px; font-weight: 700; }
QLabel#tableHead { color: @muted; font-size: 11px; font-weight: 600; }
QLabel#emptyHint { color: @muted; font-size: 13px; padding: 12px 16px; }
QLabel#paneHead { background: @subtle; color: @muted; font-size: 12px; font-weight: 600;
    padding: 8px 14px; border-bottom: 1px solid @border_soft; }
QLabel#iconTile { background: @accent_soft; border: 1px solid @accent_border; border-radius: 10px; }
QLabel#status { background: @surface; color: @text2; border: 1px solid @border; border-radius: 8px;
    padding: 8px 13px; font-size: 12px; }
QLabel#status[error="true"] { background: @danger_bg; color: @danger; border: 1px solid @danger_border; }
QLabel#pill { background: @subtle; color: @muted; border: 1px solid @border; border-radius: 12px;
    padding: 0px 10px; font-size: 12px; font-weight: 600; }
QLabel#pill[kind="ok"] { background: @ok_bg; color: @ok; border: 1px solid @ok_border; }
QLabel#pill[kind="warn"] { background: @warn_bg; color: @warn; border: 1px solid @warn_border; }
QLabel#pill[kind="accent"] { background: @accent_soft; color: @accent; border: 1px solid @accent_border; }
QLabel#pill[kind="danger"] { background: @danger_bg; color: @danger; border: 1px solid @danger_border; }

QPushButton#navBtn { background: transparent; color: @text2; border: none; border-left: 3px solid transparent;
    border-radius: 6px; text-align: left; padding: 8px 10px 8px 9px; font-size: 13px; }
QPushButton#navBtn:hover { background: @hover; color: @text; }
QPushButton#navBtn:checked { background: @accent_soft; color: @accent; border-left: 3px solid @accent; font-weight: 600; }
QPushButton#navBtn:disabled { color: @muted; }

QPushButton { background: @surface; color: @text; border: 1px solid @border_strong; border-radius: 7px;
    padding: 5px 13px; font-size: 13px; }
QPushButton:hover { background: @hover; }
QPushButton:pressed { background: @border_soft; }
QPushButton:disabled { background: @subtle; color: @muted; border: 1px solid @border; }
QPushButton#primary { background: @accent; color: @on_accent; border: 1px solid @accent; font-weight: 600; }
QPushButton#primary:hover { background: @accent_hover; border: 1px solid @accent_hover; }
QPushButton#primary:pressed { background: @accent_hover; }
QPushButton#primary:disabled { background: @subtle; color: @muted; border: 1px solid @border; }
QPushButton#dangerGhost { background: transparent; color: @danger; border: 1px solid transparent; font-weight: 600; }
QPushButton#dangerGhost:hover { background: @danger_bg; border: 1px solid @danger_border; }
QPushButton#dangerGhost:disabled { background: transparent; color: @muted; border: 1px solid transparent; }
QPushButton#toolbarBtn { padding: 4px 11px; font-size: 12px; }

QLineEdit, QPlainTextEdit, QSpinBox, QComboBox { background: @surface; color: @text; border: 1px solid @border_strong;
    border-radius: 7px; padding: 5px 9px; font-size: 13px; selection-background-color: @accent;
    selection-color: #FFFFFF; placeholder-text-color: @muted; }
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border: 1px solid @accent; }
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled { background: @subtle; color: @muted; }
QLineEdit#filterInput { background: @surface; border: 1px solid @border; padding: 4px 9px; font-size: 12px; }
QLineEdit#filterInput:focus { border: 1px solid @accent; }
QPlainTextEdit#codePane, QPlainTextEdit#codePaneReadOnly { background: @surface; border: none; border-radius: 0px;
    padding: 12px 14px; font-size: 12px; }
QPlainTextEdit#codePaneReadOnly { background: @subtle; }
QSpinBox { padding: 5px 9px; min-height: 20px; }
QComboBox { padding: 4px 28px 4px 10px; min-height: 20px; }
QComboBox::drop-down { subcontrol-origin: padding; subcontrol-position: center right; width: 26px;
    border: none; background: transparent; }
QComboBox::down-arrow { image: url("@arrow"); width: 12px; height: 12px; }
QComboBox QAbstractItemView { background: @surface; color: @text; border: 1px solid @border_strong;
    border-radius: 6px; padding: 3px; selection-background-color: @accent; selection-color: #FFFFFF; outline: 0; }

QFrame#toolRow { background: transparent; border: none; border-left: 3px solid transparent;
    border-bottom: 1px solid @border_soft; border-radius: 0px; }
QFrame#toolRow:hover { background: @hover; }
QFrame#toolRow[selected="true"] { background: @accent_soft; border-left: 3px solid @accent; }

QFrame#segTrack { background: @seg_track; border: 1px solid @border; border-radius: 8px; }
QPushButton#segBtn { background: transparent; color: @text2; border: 1px solid transparent; border-radius: 6px;
    padding: 2px 8px; font-size: 12px; }
QPushButton#segBtn:hover { color: @text; background: transparent; }
QPushButton#segBtn:checked { background: @surface; color: @text; border: 1px solid @border_strong; font-weight: 600; }
QPushButton#segBtn[accent="blue"]:checked { background: @accent; color: @on_accent; border: 1px solid @accent; }
QPushButton#segBtn[accent="amber"]:checked { background: @warn; color: @on_warn; border: 1px solid @warn; }

QScrollBar:vertical { background: transparent; width: 9px; margin: 2px 1px; }
QScrollBar::handle:vertical { background: @scroll; border-radius: 4px; min-height: 28px; }
QScrollBar::handle:vertical:hover { background: @scroll_hover; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
QScrollBar:horizontal { background: transparent; height: 9px; margin: 1px 2px; }
QScrollBar::handle:horizontal { background: @scroll; border-radius: 4px; min-width: 28px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }

QMessageBox { background: @surface; color: @text; }
QMessageBox QLabel { background: transparent; color: @text; font-size: 13px; }
QMessageBox QPushButton { min-width: 72px; }
"""


def build_style():
    return re.sub(r'@(\w+)', lambda m: T[m.group(1)], QSS)


# ---------------------------------------------------------------------------
# Flat monochrome line icons & unified geometric anchor-shield logo.
# ---------------------------------------------------------------------------
LINE_ICONS = {
    'tools': '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
    'preview': '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    'deploy': '<path d="M7 18h10.5a4 4 0 0 0 .5-7.97A6 6 0 0 0 6.4 9.2 4.5 4.5 0 0 0 7 18z"/>'
              '<path d="M12 17v-6M9.5 13.5 12 11l2.5 2.5"/>',
    'orca': '<rect x="4" y="4" width="6.5" height="6.5" rx="1.6"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.6"/>'
            '<rect x="4" y="13.5" width="6.5" height="6.5" rx="1.6"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.6"/>',
    'gpu': '<rect x="4" y="6" width="16" height="12" rx="2"/><path d="M9 10h6v4H9zM8 3v3M16 3v3M8 18v3M16 18v3"/>',
    'sync': '<path d="M21 12a9 9 0 0 0-15.5-6.3L3 8"/><path d="M3 3v5h5"/>'
            '<path d="M3 12a9 9 0 0 0 15.5 6.3L21 16"/><path d="M16 16h5v5"/>',
    'refresh': '<path d="M20 12a8 8 0 1 1-2.6-5.9"/><path d="M20 4v4.5h-4.5"/>',
    'sun': '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4'
           'M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/>',
    'moon': '<path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/>',
    'chevron': '<path d="M6 9l6 6 6-6"/>',
    'box': '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9L12 3z"/><path d="M12 12 20 7.5M12 12 4 7.5M12 12v9"/>',
}

LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect x="3" y="3" width="58" height="58" rx="15" fill="#2563EB"/>
  <path d="M32 12 48 18.5v12.2c0 10-6.6 17-16 20.3-9.4-3.3-16-10.3-16-20.3V18.5z" fill="none" stroke="#FFFFFF"
        stroke-width="3.2" stroke-linejoin="round"/>
  <circle cx="32" cy="24" r="3.2" fill="none" stroke="#FFFFFF" stroke-width="2.6"/>
  <path d="M32 27.2V42M26 31h12M23.5 35.5c1.2 4.2 4.8 6.8 8.5 6.8s7.3-2.6 8.5-6.8" fill="none"
        stroke="#FFFFFF" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""

_PIXMAP_CACHE = {}
_ARROW_DIR = None


def _render(svg, size):
    renderer = QSvgRenderer(QByteArray(svg.encode('utf-8')))
    pix = QPixmap(size * 2, size * 2)
    pix.fill(Qt.GlobalColor.transparent)
    pix.setDevicePixelRatio(2.0)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter, QRectF(0, 0, size, size))
    painter.end()
    return pix


def line_pixmap(name, size, color):
    key = (name, size, color)
    if key not in _PIXMAP_CACHE:
        svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="%s" '
               'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">%s</svg>') % (color, LINE_ICONS[name])
        _PIXMAP_CACHE[key] = _render(svg, size)
    return _PIXMAP_CACHE[key]


def logo_pixmap(size):
    key = ('logo', size)
    if key not in _PIXMAP_CACHE:
        _PIXMAP_CACHE[key] = _render(LOGO_SVG, size)
    return _PIXMAP_CACHE[key]


def icon():
    return QIcon(logo_pixmap(64))


def arrow_url(name):
    """QSS cannot draw arrows by itself; write small PNGs once and point the stylesheet at them."""
    global _ARROW_DIR
    if _ARROW_DIR is None:
        _ARROW_DIR = Path(tempfile.mkdtemp(prefix='harbor-ui-'))
        atexit.register(shutil.rmtree, str(_ARROW_DIR), True)
        for key, theme in THEMES.items():
            line_pixmap('chevron', 12, theme['muted']).save(str(_ARROW_DIR/(key + '-down.png')))
    return (_ARROW_DIR/(name + '-down.png')).as_posix()


def load_theme(root):
    try:
        return 'dark' if (Path(root)/'ui-theme').read_text(encoding='utf-8').strip() == 'dark' else 'light'
    except OSError:
        return 'light'


def save_theme(root, name):
    try:
        Path(root).mkdir(parents=True, exist_ok=True)
        (Path(root)/'ui-theme').write_text(name, encoding='utf-8')
    except OSError:
        pass


def mono_font(size=10):
    font = QFont('Cascadia Code' if sys.platform == 'win32' else 'Menlo', size)
    font.setStyleHint(QFont.StyleHint.Monospace)
    return font


# ---------------------------------------------------------------------------
# Small widget helpers
# ---------------------------------------------------------------------------
def label(text, role='muted', wrap=False):
    item = QLabel(text)
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setWordWrap(wrap)
    item.setObjectName(role)
    if wrap:
        item.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
    return item


def button(title, action, primary=False, role=None):
    item = QPushButton(title)
    item.setCursor(Qt.CursorShape.PointingHandCursor)
    item.clicked.connect(lambda _=False: action())
    if primary:
        item.setObjectName('primary')
    elif role:
        item.setObjectName(role)
    return item


def pill(text, kind='muted'):
    item = QLabel(text)
    item.setObjectName('pill')
    item.setProperty('kind', kind)
    item.setFixedHeight(24)
    item.setAlignment(Qt.AlignmentFlag.AlignCenter)
    item.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
    return item


def set_pill(item, text, kind):
    item.setText(text)
    item.setProperty('kind', kind)
    repolish(item)


def repolish(widget):
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def row(*widgets, spacing=8, margins=(0, 0, 0, 0)):
    box = QHBoxLayout()
    box.setContentsMargins(*margins)
    box.setSpacing(spacing)
    for widget in widgets:
        if widget is None:
            box.addStretch()
        else:
            box.addWidget(widget)
    return box


def plain(layout_cls=QVBoxLayout, margins=(0, 0, 0, 0), spacing=0):
    holder = QWidget(objectName='insetRow')
    lay = layout_cls(holder)
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    return holder, lay


def hairline(left_inset=0):
    holder, lay = plain(QHBoxLayout, (left_inset, 0, 0, 0))
    lay.addWidget(QFrame(objectName='hairline'))
    return holder


def make_card():
    card = QFrame(objectName='card')
    lay = QVBoxLayout(card)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(0)
    return card, lay


def card_head(title, sub=None, right=None):
    holder, box = plain(QHBoxLayout, (16, 11, 16, 11), 10)
    text = QVBoxLayout()
    text.setContentsMargins(0, 0, 0, 0)
    text.setSpacing(1)
    text.addWidget(label(title, 'cardTitle'))
    if sub:
        text.addWidget(label(sub, 'rowSub'))
    box.addLayout(text, 1)
    if right is not None:
        box.addWidget(right, 0, Qt.AlignmentFlag.AlignVCenter)
    return holder


def stat_card(title, sub_text=''):
    card = QFrame(objectName='statCard')
    lay = QVBoxLayout(card)
    lay.setContentsMargins(16, 11, 16, 11)
    lay.setSpacing(2)
    lay.addWidget(label(title, 'statLabel'))
    value = label('—', 'statValue')
    lay.addWidget(value)
    sub = label(sub_text, 'rowSub')
    lay.addWidget(sub)
    return card, value, sub


EXTRA_W = 88


def form_row(title, sub, field, extra=None, field_width=260):
    holder, box = plain(QHBoxLayout, (16, 8, 16, 8), 12)
    text = QVBoxLayout()
    text.setContentsMargins(0, 0, 0, 0)
    text.setSpacing(1)
    text.addWidget(label(title, 'rowTitle'))
    if sub:
        text.addWidget(label(sub, 'rowSub'))
    box.addLayout(text, 1)
    field.setFixedWidth(field_width)
    box.addWidget(field, 0, Qt.AlignmentFlag.AlignVCenter)
    if extra is None:
        spacer = QWidget(objectName='insetRow')
        spacer.setFixedWidth(EXTRA_W)
        box.addWidget(spacer)
    else:
        extra.setFixedWidth(EXTRA_W)
        box.addWidget(extra, 0, Qt.AlignmentFlag.AlignVCenter)
    return holder


def info_row(title, value):
    holder, box = plain(QHBoxLayout, (16, 11, 16, 11), 12)
    head = label(title, 'rowTitle')
    head.setFixedWidth(110)
    box.addWidget(head)
    box.addStretch()
    box.addWidget(value)
    return holder


class SegmentedControl(QWidget):
    """Segmented control with a QComboBox-compatible currentIndex API."""

    currentIndexChanged = Signal(int)

    def __init__(self, labels, accents=None, width=None, parent=None):
        super().__init__(parent)
        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        track = QFrame(objectName='segTrack')
        inner = QHBoxLayout(track)
        inner.setContentsMargins(2, 2, 2, 2)
        inner.setSpacing(2)

        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self._buttons = []
        for idx, text in enumerate(labels):
            btn = QPushButton(text, objectName='segBtn')
            btn.setCheckable(True)
            btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            if accents and idx < len(accents) and accents[idx]:
                btn.setProperty('accent', accents[idx])
            self._group.addButton(btn, idx)
            self._buttons.append(btn)
            inner.addWidget(btn, 1)

        if self._buttons:
            self._buttons[0].setChecked(True)
        self._group.idClicked.connect(self.currentIndexChanged.emit)
        outer.addWidget(track)
        self.setFixedHeight(30)
        self.setSizePolicy(QSizePolicy.Policy.Fixed if width else QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        if width:
            self.setFixedWidth(width)

    def currentIndex(self):
        idx = self._group.checkedId()
        return idx if idx >= 0 else 0

    def setCurrentIndex(self, index):
        if 0 <= index < len(self._buttons):
            was = self.currentIndex()
            self._buttons[index].setChecked(True)
            if index != was:
                self.currentIndexChanged.emit(index)


class ToolRow(QFrame):
    """One tool: icon, name, parameter count and return-mode selector. Clicking inspects its schema."""

    picked = Signal(str)

    def __init__(self, name, summary, choice):
        super().__init__()
        self.name = name
        self.setObjectName('toolRow')
        self.setProperty('selected', False)
        self.setFixedHeight(48)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(11, 0, 14, 0)
        lay.setSpacing(10)

        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(16, 16)
        title = label(name, 'toolName')
        title.setFont(mono_font(10))
        title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        meta = label(summary, 'rowSub')
        meta.setFixedWidth(60)
        lay.addWidget(self.icon_lbl)
        lay.addWidget(title, 1)
        lay.addWidget(meta)
        lay.addWidget(choice, 0, Qt.AlignmentFlag.AlignVCenter)
        self.refresh_icon()

    def mousePressEvent(self, event):
        self.picked.emit(self.name)
        super().mousePressEvent(event)

    def set_selected(self, on):
        self.setProperty('selected', bool(on))
        repolish(self)
        self.refresh_icon()

    def refresh_icon(self):
        color = T['accent'] if self.property('selected') else T['muted']
        self.icon_lbl.setPixmap(line_pixmap('box', 15, color))


class Job(QThread):
    done = Signal(object, str)

    def __init__(self, action, error):
        super().__init__()
        self.action, self.error = action, error

    def run(self):
        try:
            self.done.emit(self.action(), '')
        except OrcaError as exc:
            self.done.emit(None, str(exc))
        except Exception:
            self.done.emit(None, self.error)


class Window(QWidget):
    def __init__(self, source, root, smoke=False, theme_override=None):
        super().__init__()
        self.setObjectName('root')
        self.root = root
        self.toolkit = Toolkit(source)
        self.job = self.review = None
        self.smoke = smoke
        self.theme_name = theme_override if theme_override in THEMES else load_theme(root)
        self.app = gateway.Gateway(SimpleNamespace(tools=[], sample=True), root)
        self.tool_rows = {}
        self.tool_choices = {}
        self.selected_tool = ''

        self.setWindowTitle('MCP Harbor')
        self.setWindowIcon(icon())
        self.resize(1160, 780)
        self.setMinimumSize(920, 640)

        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # ---- Left Sidebar ----
        side = QFrame(objectName='sidebar')
        side.setFixedWidth(232)
        bar = QVBoxLayout(side)
        bar.setContentsMargins(12, 16, 12, 14)
        bar.setSpacing(12)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(4, 0, 4, 2)
        brand_row.setSpacing(10)
        logo = QLabel()
        logo.setFixedSize(32, 32)
        logo.setPixmap(logo_pixmap(32))
        brand_text = QVBoxLayout()
        brand_text.setContentsMargins(0, 0, 0, 0)
        brand_text.setSpacing(1)
        brand_text.addWidget(label('MCP Harbor', 'brand'))
        brand_text.addWidget(label('本机网关控制台', 'brandSub'))
        brand_row.addWidget(logo)
        brand_row.addLayout(brand_text, 1)
        bar.addLayout(brand_row)

        bar.addWidget(label('控制台', 'navHead'))

        self._pages = [
            ('服务与工具', 'tools', self.tools_page),
            ('脱敏预览', 'preview', self.preview_page),
            ('一键部署', 'deploy', self.deploy_page),
            ('GPU 桥接', 'gpu', self.gpu_page),
            ('Orca 套件', 'orca', self.orca_page),
            ('更新与同步', 'sync', self.sync_page),
        ]
        self.gpu_data = None
        self.tk_data = None
        self.sync_fingerprint = ''
        self.updater_ref = None
        self.nav = []
        nav_box = QVBoxLayout()
        nav_box.setContentsMargins(0, 0, 0, 0)
        nav_box.setSpacing(3)

        # ---- Right Main Area ----
        main_area = QWidget(objectName='root')
        content = QVBoxLayout(main_area)
        content.setContentsMargins(0, 0, 0, 0)
        content.setSpacing(0)

        toolbar = QFrame(objectName='toolbar')
        toolbar.setFixedHeight(54)
        tbar = QHBoxLayout(toolbar)
        tbar.setContentsMargins(24, 0, 24, 0)
        tbar.setSpacing(8)
        tbar.addWidget(label('MCP Harbor', 'crumb'))
        tbar.addWidget(label('/', 'crumb'))
        self.page_title = label('服务与工具', 'pageTitle')
        tbar.addWidget(self.page_title)
        tbar.addStretch()

        self.conn_pill = pill('未连接', 'muted')
        self.theme_btn = button('深色', self.toggle_theme, role='toolbarBtn')
        self.theme_btn.setIconSize(QSize(14, 14))
        self.refresh_btn = button('刷新', self.refresh_current, role='toolbarBtn')
        self.refresh_btn.setIconSize(QSize(14, 14))
        tbar.addWidget(self.conn_pill, 0, Qt.AlignmentFlag.AlignVCenter)
        tbar.addWidget(self.theme_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        tbar.addWidget(self.refresh_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        content.addWidget(toolbar)

        self.stack = QStackedWidget()
        content.addWidget(self.stack, 1)

        status_wrap = QHBoxLayout()
        status_wrap.setContentsMargins(24, 4, 24, 14)
        status_wrap.setSpacing(0)
        self.status = label('本机管理 · 默认关闭所有工具，远程连接仅限 Tailscale。', 'status', wrap=True)
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        status_wrap.addWidget(self.status, 1)
        content.addLayout(status_wrap)

        for i, (title, _icon_name, build) in enumerate(self._pages):
            nav = button(title, lambda index=i: self.select(index), role='navBtn')
            nav.setCheckable(True)
            nav.setIconSize(QSize(16, 16))
            nav.setFixedHeight(36)
            self.nav.append(nav)
            nav_box.addWidget(nav)

            page = QWidget(objectName='page')
            layout = QVBoxLayout(page)
            layout.setContentsMargins(24, 16, 24, 8)
            layout.setSpacing(12)
            build(layout)
            self.stack.addWidget(page)
        bar.addLayout(nav_box)

        bar.addStretch()

        side_card = QFrame(objectName='sideCard')
        sc_lay = QVBoxLayout(side_card)
        sc_lay.setContentsMargins(12, 10, 12, 10)
        sc_lay.setSpacing(3)
        sc_lay.addWidget(label('Tailscale IPv4', 'sideTitle'))
        self.tailnet_ip = label('仅限私网对端接入', 'sideIp')
        self.tailnet_ip.setFont(mono_font(9))
        sc_lay.addWidget(self.tailnet_ip)
        sc_lay.addWidget(label('不监听公网端口', 'footSub'))
        bar.addWidget(side_card)

        foot_box = QVBoxLayout()
        foot_box.setContentsMargins(6, 2, 6, 0)
        foot_box.setSpacing(2)
        self.release = label('', 'foot')
        foot_box.addWidget(self.release)
        bar.addLayout(foot_box)

        outer.addWidget(side)
        outer.addWidget(main_area, 1)

        self.set_theme(self.theme_name, persist=False)
        self.select(0)
        self.stats = QTimer(self)
        self.stats.timeout.connect(self.update_counts)
        self.stats.start(2000)
        self.update_counts()

    # ---- Theme ----
    def toggle_theme(self):
        self.set_theme('dark' if self.theme_name == 'light' else 'light')

    def set_theme(self, name, persist=True):
        self.theme_name = 'dark' if name == 'dark' else 'light'
        T.clear()
        T.update(THEMES[self.theme_name])
        T['arrow'] = arrow_url(self.theme_name)
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(build_style())
        if persist and not self.smoke:
            save_theme(self.root, self.theme_name)
        self._refresh_icons()

    def _refresh_icons(self):
        for btn, (_title, icon_name, _build) in zip(self.nav, self._pages):
            color = T['accent'] if btn.isChecked() else T['muted']
            btn.setIcon(QIcon(line_pixmap(icon_name, 16, color)))
        if self.theme_name == 'dark':
            self.theme_btn.setText('浅色')
            self.theme_btn.setIcon(QIcon(line_pixmap('sun', 14, T['text2'])))
        else:
            self.theme_btn.setText('深色')
            self.theme_btn.setIcon(QIcon(line_pixmap('moon', 14, T['text2'])))
        self.refresh_btn.setIcon(QIcon(line_pixmap('refresh', 14, T['text2'])))
        if hasattr(self, 'orca_tile'):
            self.orca_tile.setPixmap(line_pixmap('orca', 24, T['accent']))
        for row_widget in self.tool_rows.values():
            row_widget.refresh_icon()

    # ---- Navigation & Async Jobs ----
    def refresh_current(self):
        idx = self.stack.currentIndex()
        if idx == 0:
            self.populate_tools()
            self.update_counts()
            self.note('已刷新本机工具列表与统计状态。')
        elif idx == 1:
            self.preview()
            self.note('已按当前策略重新计算脱敏预览。')
        elif idx == 2:
            self.refresh()
        elif idx == 3:
            self.refresh_gpu()
        elif idx == 4:
            self.refresh_toolkit()
            self.detect()
        elif idx == 5:
            self.refresh_sync_peers()

    def select(self, index):
        for n, item in enumerate(self.nav):
            item.setChecked(n == index)
        self.stack.setCurrentIndex(index)
        self.page_title.setText(self._pages[index][0])
        self._refresh_icons()
        if not self.smoke:
            if index == 2:
                self.refresh()
            elif index == 3:
                self.refresh_gpu()
            elif index == 4:
                self.refresh_toolkit()
            elif index == 5:
                self.refresh_sync_peers()

    def note(self, text, error=False):
        self.status.setProperty('error', error)
        repolish(self.status)
        self.status.setText(text)

    def start(self, action, callback, progress, error):
        if self.job:
            return
        self.note(progress)
        self.stack.setEnabled(False)
        self.refresh_btn.setEnabled(False)
        for nav in self.nav:
            nav.setEnabled(False)
        self.job = Job(action, error)
        self.callback = callback
        self.job.done.connect(self.finish)
        self.job.start()

    def finish(self, value, error):
        self.job.wait()
        self.job.deleteLater()
        self.job = None
        self.stack.setEnabled(True)
        self.refresh_btn.setEnabled(True)
        for nav in self.nav:
            nav.setEnabled(True)
        if error:
            self.note(error, True)
        else:
            self.callback(value)

    # ---- Page 0: 服务与工具 ----
    def tools_page(self, layout):
        # Top compact stdio connection card (no redundant unlabeled ToggleSwitch)
        service_card, service_lay = make_card()
        self.program = QLineEdit(placeholderText='本机 MCP 可执行文件，例如 python3 或 node')
        self.program.setFont(mono_font(10))
        browse_btn = button('浏览…', self._browse_program)
        self.connection = button('连接服务', self.connect_service, True)

        prog_row, play = plain(QHBoxLayout, (14, 11, 14, 10), 10)
        prog_lbl = label('服务程序', 'rowTitle')
        prog_lbl.setFixedWidth(68)
        play.addWidget(prog_lbl)
        play.addWidget(self.program, 1)
        play.addWidget(browse_btn)
        play.addWidget(self.connection)
        service_lay.addWidget(prog_row)
        service_lay.addWidget(hairline(0))

        self.args = QPlainTextEdit(placeholderText='启动参数：每行一个参数，路径包含空格时无需加引号')
        self.args.setFont(mono_font(10))
        self.args.setFixedHeight(44)
        args_row, alay = plain(QHBoxLayout, (14, 9, 14, 10), 10)
        args_lbl = label('启动参数', 'rowTitle')
        args_lbl.setFixedWidth(68)
        alay.addWidget(args_lbl, 0, Qt.AlignmentFlag.AlignTop)
        alay.addWidget(self.args, 1)
        service_lay.addWidget(args_row)
        layout.addWidget(service_card)

        # 3-Column KPI Stat Strip
        stats_box = QHBoxLayout()
        stats_box.setContentsMargins(0, 0, 0, 0)
        stats_box.setSpacing(12)
        c1, self.stat_open, self.stat_blocked = stat_card('已开放工具', '已排除 0 个不兼容')
        c2, self.stat_calls, self.stat_sent = stat_card('本次调用', '列表 0 B · 原始 0 B')
        c3, self.stat_bytes, self.stat_budget = stat_card('正文返回', '单次上限 4096 B')
        for c in (c1, c2, c3):
            stats_box.addWidget(c, 1)
        layout.addLayout(stats_box)

        # 2-Column Main Workbench Split: Tool Permissions (Left) + Schema Inspector (Right)
        split = QHBoxLayout()
        split.setContentsMargins(0, 0, 0, 0)
        split.setSpacing(14)

        # Left: Tool Permissions Card
        tools_card, tools_lay = make_card()
        self.filter_seg = SegmentedControl(['全部', '已开放', '已关闭'], width=174)
        self.filter_seg.currentIndexChanged.connect(self._apply_tool_filter)
        self.filter_input = QLineEdit(objectName='filterInput', placeholderText='筛选工具…')
        self.filter_input.setFixedWidth(156)
        self.filter_input.textChanged.connect(self._apply_tool_filter)

        tools_lay.addWidget(card_head('MCP 工具权限', '默认关闭全部工具，点击工具行在右侧检视参数结构'))
        tools_lay.addWidget(hairline(0))

        bar_frame = QFrame(objectName='subBar')
        bar_lay = QHBoxLayout(bar_frame)
        bar_lay.setContentsMargins(14, 8, 14, 8)
        bar_lay.setSpacing(10)
        bar_lay.addWidget(self.filter_seg)
        bar_lay.addStretch()
        bar_lay.addWidget(self.filter_input)
        tools_lay.addWidget(bar_frame)
        tools_lay.addWidget(hairline(0))

        col_head, clay = plain(QHBoxLayout, (14, 7, 14, 7), 10)
        clay.addWidget(label('工具名称', 'tableHead'), 1)
        param_h = label('参数', 'tableHead')
        param_h.setFixedWidth(60)
        clay.addWidget(param_h)
        mode_h = label('返回策略', 'tableHead')
        mode_h.setFixedWidth(212)
        mode_h.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        clay.addWidget(mode_h)
        self.tools_col_head = col_head
        tools_lay.addWidget(col_head)
        self.tools_col_line = hairline(0)
        tools_lay.addWidget(self.tools_col_line)

        self.tools_scroll = QScrollArea()
        self.tools_scroll.setWidgetResizable(True)
        self.tools_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.tools_host = QWidget(objectName='insetRow')
        self.tools_list_lay = QVBoxLayout(self.tools_host)
        self.tools_list_lay.setContentsMargins(0, 0, 0, 0)
        self.tools_list_lay.setSpacing(0)
        self.tools_list_lay.addStretch()
        self.tools_scroll.setWidget(self.tools_host)
        tools_lay.addWidget(self.tools_scroll, 1)

        self.empty_tools_hint = label('连接本机 stdio MCP 服务后将在此列出工具，默认关闭所有权限。', 'emptyHint', wrap=True)
        self.empty_tools_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_panel, empty = plain(QVBoxLayout, (20, 20, 20, 20), 10)
        empty.addStretch()
        empty.addWidget(self.empty_tools_hint)
        self.example_button = button('载入离线示例', self.example)
        empty.addWidget(self.example_button, 0, Qt.AlignmentFlag.AlignHCenter)
        empty.addStretch()
        tools_lay.addWidget(self.empty_panel, 1)

        tools_lay.addWidget(hairline(0))

        # Action footer inside Permissions card
        self.budget = QSpinBox(minimum=512, maximum=32768, value=4096, singleStep=512)
        self.budget.setButtonSymbols(QAbstractSpinBox.ButtonSymbols.NoButtons)
        self.budget.setSuffix(' B')
        self.budget.setFixedWidth(88)
        self.budget.valueChanged.connect(lambda v: self.stat_budget.setText(f'单次上限 {v} B'))
        self.deny_btn = button('全部关闭', self.deny_all, role='dangerGhost')
        self.deny_btn.setEnabled(False)
        self.save = button('应用权限', self.apply, True)
        self.save.setEnabled(False)

        action_bar = QFrame(objectName='cardFoot')
        abar = QHBoxLayout(action_bar)
        abar.setContentsMargins(14, 10, 14, 10)
        abar.setSpacing(8)
        abar.addWidget(label('正文上限', 'rowSub'))
        abar.addWidget(self.budget)
        abar.addStretch()
        abar.addWidget(self.deny_btn)
        abar.addWidget(self.save)
        tools_lay.addWidget(action_bar)

        # Right: Docked Schema Inspector Card
        insp_card, insp_lay = make_card()
        insp_lay.addWidget(card_head('工具参数结构', '只读检视 inputSchema 与声明属性'))
        insp_lay.addWidget(hairline(0))

        meta_bar = QFrame(objectName='subBar')
        mlay = QHBoxLayout(meta_bar)
        mlay.setContentsMargins(14, 9, 14, 9)
        mlay.setSpacing(8)
        self.schema_name = label('未选择工具', 'toolName')
        self.schema_name.setFont(mono_font(10))
        self.schema_pill = pill('—', 'muted')
        mlay.addWidget(self.schema_name, 1)
        mlay.addWidget(self.schema_pill)
        insp_lay.addWidget(meta_bar)
        insp_lay.addWidget(hairline(0))

        self.schema_tags = label('', 'rowSub', wrap=True)
        tags_wrap, tlay = plain(QHBoxLayout, (14, 8, 14, 0))
        tlay.addWidget(self.schema_tags)
        self.schema_tags_wrap = tags_wrap
        self.schema_tags_wrap.setVisible(False)
        insp_lay.addWidget(tags_wrap)

        self.schema_code = QPlainTextEdit(readOnly=True)
        self.schema_code.setObjectName('codePane')
        self.schema_code.setFont(mono_font(9))
        self.schema_code.setPlainText('选择左侧工具行即可查看其参数结构（JSON Schema）。')
        insp_lay.addWidget(self.schema_code, 1)

        insp_lay.addWidget(hairline(0))
        insp_foot = QFrame(objectName='cardFoot')
        iflay = QHBoxLayout(insp_foot)
        iflay.setContentsMargins(14, 8, 14, 8)
        iflay.addWidget(label('工具说明、默认值、示例与上游通知不会转发。', 'rowSub', wrap=True))
        insp_lay.addWidget(insp_foot)

        split.addWidget(tools_card, 16)
        split.addWidget(insp_card, 10)
        layout.addLayout(split, 1)

        self.populate_tools()

    def _browse_program(self):
        filename, _ = QFileDialog.getOpenFileName(self.program, '选择 MCP 服务或解释器')
        if filename:
            self.program.setText(filename)

    def _clear_tools_list(self):
        while self.tools_list_lay.count():
            item = self.tools_list_lay.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        self.tool_rows.clear()
        self.tool_choices.clear()

    def populate_tools(self):
        tools = getattr(self.app, 'tools', {}) or {}
        rules = self.app.state().get('rules', {})
        self._clear_tools_list()

        for name, tool in tools.items():
            props = (tool.get('inputSchema') or {}).get('properties') or {}
            summary = f'{len(props)} 参数' if props else '无参数'
            choice = SegmentedControl(['关闭', '仅摘要', '过滤后正文'], accents=['', 'blue', 'amber'], width=212)
            mode = rules.get(name)
            choice.setCurrentIndex(1 if mode == 'summary' else 2 if mode == 'filtered' else 0)
            choice.currentIndexChanged.connect(lambda _idx, n=name: self._on_mode_changed(n))

            row_widget = ToolRow(name, summary, choice)
            row_widget.picked.connect(self.inspect_tool)
            self.tool_rows[name] = row_widget
            self.tool_choices[name] = choice
            self.tools_list_lay.addWidget(row_widget)

        self.tools_list_lay.addStretch()

        has_tools = len(tools) > 0
        connected = not self.app.state()['sample']
        self.tools_scroll.setVisible(has_tools)
        self.tools_col_head.setVisible(has_tools)
        self.tools_col_line.setVisible(has_tools)
        self.empty_panel.setVisible(not has_tools)
        self.example_button.setVisible(self.app.state()['sample'])
        self.save.setEnabled(has_tools)
        self.deny_btn.setEnabled(has_tools)

        if connected:
            self.connection.setText('断开服务')
            set_pill(self.conn_pill, '本机已连接', 'ok')
        elif has_tools:
            self.connection.setText('退出示例')
            set_pill(self.conn_pill, '离线示例', 'warn')
        else:
            self.connection.setText('连接服务')
            set_pill(self.conn_pill, '未连接', 'muted')

        if connected and not has_tools:
            self.empty_tools_hint.setText('没有可授权的工具，请检查 MCP 服务输出。')
        else:
            self.empty_tools_hint.setText('连接本机 stdio MCP 服务后将在此列出工具，默认关闭所有权限。')

        if has_tools:
            target = self.selected_tool if self.selected_tool in tools else next(iter(tools))
            self.inspect_tool(target)
            self._apply_tool_filter()
        else:
            self.inspect_tool('')

    def _on_mode_changed(self, name):
        if self.selected_tool == name:
            self.inspect_tool(name)
        self._apply_tool_filter()

    def _apply_tool_filter(self, *_args):
        query = self.filter_input.text().strip().lower()
        tab = self.filter_seg.currentIndex()  # 0=all, 1=open, 2=closed
        for name, row_widget in self.tool_rows.items():
            idx = self.tool_choices[name].currentIndex()
            match_text = not query or query in name.lower()
            match_tab = tab == 0 or (tab == 1 and idx > 0) or (tab == 2 and idx == 0)
            row_widget.setVisible(match_text and match_tab)

    def inspect_tool(self, name):
        self.selected_tool = name
        for key, row_widget in self.tool_rows.items():
            row_widget.set_selected(key == name)
        tool = (getattr(self.app, 'tools', {}) or {}).get(name)
        if not tool:
            self.schema_name.setText('未选择工具')
            set_pill(self.schema_pill, '—', 'muted')
            self.schema_tags_wrap.setVisible(False)
            self.schema_code.setPlainText('选择左侧工具行即可查看其参数结构（JSON Schema）。')
            return

        choice = self.tool_choices.get(name)
        idx = choice.currentIndex() if choice else 0
        pill_map = {0: ('关闭', 'muted'), 1: ('仅摘要', 'accent'), 2: ('过滤后正文', 'warn')}
        text, kind = pill_map.get(idx, ('关闭', 'muted'))
        self.schema_name.setText(name)
        set_pill(self.schema_pill, text, kind)

        props = (tool.get('inputSchema') or {}).get('properties') or {}
        required = (tool.get('inputSchema') or {}).get('required') or []
        tags = [f'{len(props)} 个参数' if props else '无参数']
        if required:
            tags.append(f'{len(required)} 个必填')
        for k, v in (tool.get('annotations') or {}).items():
            if v is True:
                tags.append(k)
        self.schema_tags.setText(' · '.join(tags))
        self.schema_tags_wrap.setVisible(True)
        self.schema_code.setPlainText(json.dumps(tool, indent=2, ensure_ascii=False))

    def example(self):
        tools = [dict(name='sample_status', inputSchema={'type': 'object', 'properties': {}},
                      annotations={'readOnlyHint': True})]
        server = SimpleNamespace(sample=True, tools=tools)
        self.connected((gateway.Gateway(server, self.root), ''))
        self.note('离线示例仅用于体验授权流程。可在「脱敏预览」比较返回内容。')

    def update_counts(self):
        s = self.app.state()
        total = len(s['tools']) + s['blocked']
        self.stat_open.setText(f"{len(s['rules'])} / {total}")
        self.stat_blocked.setText(f"已排除 {s['blocked']} 个不兼容工具")
        self.stat_calls.setText(f"{s['calls']} 次")
        self.stat_sent.setText(f"列表 {s['sent']} B · 原始 {s['raw']} B")
        self.stat_bytes.setText(f"{s['before']} → {s['after']} B")
        self.stat_budget.setText(f"单次上限 {self.budget.value()} B")
        if s.get('peer'):
            self.tailnet_ip.setText(f"{s['peer']} · {s.get('worker', '')}")

    def connect_service(self):
        if not self.app.state()['sample'] or self.app.tools:
            self.stop_service()
            self.app = gateway.Gateway(SimpleNamespace(tools=[], sample=True), self.root)
            self.populate_tools()
            self.update_counts()
            self.note('服务已断开，远程监听和本次授权已关闭。')
            return
        program = self.program.text().strip()
        if not program:
            self.note('请先选择可执行程序。', True)
            return
        command = [program, *self.args.toPlainText().splitlines()]

        def connect():
            server = gateway.LocalServer(command)
            try:
                app = gateway.Gateway(server, self.root)
            except Exception:
                server.close()
                raise
            path = self.root/'connection.json'
            if path.exists():
                try:
                    app.serve_peer(json.loads(path.read_bytes()))
                except Exception:
                    return app, '本机服务已连接，未能恢复私网监听。请检查 Tailscale、端口占用并重连。'
            return app, ''
        self.start(connect, self.connected, '正在读取工具列表…', '连接失败。请检查程序、参数和 stdio 协议。')

    def connected(self, result):
        self.app, warning = result
        self.populate_tools()
        self.update_counts()
        self.note(warning or ('已恢复私网监听，请重新审核工具。' if self.app.listener else '本机服务已连接。请选择权限后应用。'), bool(warning))

    def deny_all(self):
        for choice in self.tool_choices.values():
            choice.setCurrentIndex(0)
        self.apply()

    def apply(self):
        rules = {}
        for name, choice in self.tool_choices.items():
            index = choice.currentIndex()
            if index:
                rules[name] = ('summary', 'filtered')[index - 1]
        try:
            self.app.preferences({'rules': rules, 'budget': self.budget.value()})
        except ValueError:
            self.note('工具声明过大，请减少授权工具。', True)
            return
        self.update_counts()
        if self.selected_tool:
            self.inspect_tool(self.selected_tool)
        self.note(f"已应用，工具列表 {self.app.state()['sent']} 字节。请在客户端刷新工具。")

    # ---- Page 1: 脱敏预览 ----
    def preview_page(self, layout):
        ctrl_card, ctrl_lay = make_card()
        self.mode = SegmentedControl(['仅摘要', '过滤后正文'], accents=['blue', 'amber'], width=186)
        self.byte_pill = pill('0 → 0 字节', 'accent')
        self.reset_sample_btn = button('恢复示例', self.reset_sample)
        self.preview_btn = button('预览结果', self.preview, True)

        ctrl_row, crow = plain(QHBoxLayout, (16, 12, 16, 12), 10)
        text = QVBoxLayout()
        text.setContentsMargins(0, 0, 0, 0)
        text.setSpacing(2)
        title_line = QHBoxLayout()
        title_line.setContentsMargins(0, 0, 0, 0)
        title_line.setSpacing(10)
        title_line.addWidget(label('过滤策略与本机预览', 'cardTitle'))
        title_line.addWidget(self.byte_pill)
        title_line.addStretch()
        text.addLayout(title_line)
        text.addWidget(label('预览只在本机运行，不发送至外部网络', 'rowSub'))
        crow.addLayout(text, 1)
        crow.addWidget(self.mode, 0, Qt.AlignmentFlag.AlignVCenter)
        crow.addWidget(self.reset_sample_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        crow.addWidget(self.preview_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        ctrl_lay.addWidget(ctrl_row)
        layout.addWidget(ctrl_card)

        diff_card, diff_lay = make_card()
        split = QHBoxLayout()
        split.setContentsMargins(0, 0, 0, 0)
        split.setSpacing(0)

        mono = mono_font(10)

        left_col = QVBoxLayout()
        left_col.setContentsMargins(0, 0, 0, 0)
        left_col.setSpacing(0)
        left_col.addWidget(label('原始输入（JSON 或普通文本）', 'paneHead'))
        self.sample = QPlainTextEdit(DEFAULT_SAMPLE_JSON)
        self.sample.setObjectName('codePane')
        self.sample.setFont(mono)
        left_col.addWidget(self.sample, 1)

        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)
        right_col.addWidget(label('脱敏后输出（客户端可见正文）', 'paneHead'))
        self.output = QPlainTextEdit(readOnly=True)
        self.output.setObjectName('codePaneReadOnly')
        self.output.setFont(mono)
        right_col.addWidget(self.output, 1)

        split.addLayout(left_col, 1)
        split.addWidget(QFrame(objectName='vHairline'))
        split.addLayout(right_col, 1)
        diff_lay.addLayout(split, 1)

        diff_lay.addWidget(hairline(0))
        foot_bar = QFrame(objectName='cardFoot')
        flay = QHBoxLayout(foot_bar)
        flay.setContentsMargins(14, 8, 14, 8)
        flay.addWidget(label('数值按 UTF-8 字节统计，实际 token 用量由模型决定。正文过滤不能保证移除所有敏感信息。', 'rowSub'))
        diff_lay.addWidget(foot_bar)
        layout.addWidget(diff_card, 1)

        self.mode.currentIndexChanged.connect(self.preview)
        self.preview()

    def reset_sample(self):
        self.sample.setPlainText(DEFAULT_SAMPLE_JSON)
        self.mode.setCurrentIndex(0)
        self.preview()
        self.note('已恢复默认示例内容。')

    def preview(self):
        text = self.sample.toPlainText()
        try:
            out = policy.result({'content': [{'type': 'text', 'text': text}]},
                                self.mode.currentIndex() == 1, self.budget.value())['content'][0]['text']
        except (ValueError, RecursionError):
            self.note('输入过于复杂或格式不支持。', True)
            return
        self.output.setPlainText(out)
        set_pill(self.byte_pill, f'{len(text.encode())} → {len(out.encode())} 字节', 'accent')

    # ---- Page 2: 一键部署 ----
    def deploy_page(self, layout):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget(objectName='insetRow')
        inner = QVBoxLayout(body)
        inner.setContentsMargins(0, 0, 4, 0)
        inner.setSpacing(12)

        node_card, node_lay = make_card()
        node_lay.addWidget(card_head('目标节点与运行账号', '创建独立普通账号并验证 Tailscale 私网回连'))
        node_lay.addWidget(hairline(0))

        self.peers = QComboBox()
        self.port = QSpinBox(minimum=1, maximum=65535, value=22)
        self.port.setButtonSymbols(QAbstractSpinBox.ButtonSymbols.NoButtons)
        self.admin = QLineEdit('root')
        self.worker = QLineEdit('mcpclient')

        node_lay.addWidget(form_row('Tailscale 节点', '仅展示同一 Tailscale 私网对端', self.peers,
                                    extra=button('刷新节点', self.refresh)))
        node_lay.addWidget(hairline(16))
        node_lay.addWidget(form_row('SSH 端口', 'Linux VPS 远程管理端口', self.port))
        node_lay.addWidget(hairline(16))
        node_lay.addWidget(form_row('部署管理员', '用于初始化账号与 ACL 权限', self.admin))
        node_lay.addWidget(hairline(16))
        node_lay.addWidget(form_row('新运行账号', '隔离运行 Claude Code 的普通账号', self.worker))
        inner.addWidget(node_card)

        auth_card, auth_lay = make_card()
        auth_lay.addWidget(card_head('SSH 认证凭据', '口令与密码仅用于本次部署，不写入磁盘'))
        auth_lay.addWidget(hairline(0))

        self.key = QLineEdit(placeholderText='可留空，使用 SSH Agent 或默认密钥')
        self.phrase = QLineEdit(echoMode=QLineEdit.EchoMode.Password, placeholderText='私钥无口令可留空')
        self.password = QLineEdit(echoMode=QLineEdit.EchoMode.Password, placeholderText='使用私钥或 Agent 时可留空')

        auth_lay.addWidget(form_row('私钥文件', '支持 OpenSSH 私钥', self.key,
                                    extra=button('浏览…', self._browse_key)))
        auth_lay.addWidget(hairline(16))
        auth_lay.addWidget(form_row('私钥口令', '解密加密私钥时填写', self.phrase))
        auth_lay.addWidget(hairline(16))
        auth_lay.addWidget(form_row('SSH 密码', '管理员登录密码', self.password))
        auth_lay.addWidget(hairline(0))

        submit_bar = QFrame(objectName='cardFoot')
        slay = QHBoxLayout(submit_bar)
        slay.setContentsMargins(16, 9, 16, 9)
        slay.setSpacing(12)
        slay.addWidget(label('部署前会弹出主机指纹核对窗口，请通过可信渠道确认一致。', 'rowSub'), 1)
        slay.addWidget(button('核对指纹并一键部署', self.probe, True))
        auth_lay.addWidget(submit_bar)
        inner.addWidget(auth_card)

        cmd_card, cmd_lay = make_card()
        cmd_lay.addWidget(card_head('部署输出与验证命令', '部署成功后在 VPS 管理终端运行下方命令完成登录'))
        cmd_lay.addWidget(hairline(0))
        self.command = QPlainTextEdit(readOnly=True, placeholderText='成功后，在 VPS 管理终端运行这里生成的命令。')
        self.command.setObjectName('codePaneReadOnly')
        self.command.setFont(mono_font(10))
        self.command.setFixedHeight(78)
        cmd_lay.addWidget(self.command)
        inner.addWidget(cmd_card)
        inner.addStretch()

        scroll.setWidget(body)
        layout.addWidget(scroll, 1)

    def _browse_key(self):
        filename, _ = QFileDialog.getOpenFileName(self.key, '选择 SSH 私钥')
        if filename:
            self.key.setText(filename)

    def refresh(self):
        self.peers.clear()

        def display(data):
            self.peers.addItems(data['peers'])
            if data.get('local'):
                self.tailnet_ip.setText(data['local'])
            self.note('仅展示 Tailscale 私网地址。' if data['peers'] else '未找到对端，请检查两端 Tailscale 登录和访问策略。', not data['peers'])
        self.start(lambda: self.app.state(True), display, '正在核对 Tailscale 节点…', '无法检查网络。')

    def probe(self):
        if self.app.state()['sample'] or not self.peers.currentText():
            self.note('请先连接本机服务并选择 Tailscale 节点。', True)
            return
        self.command.clear()
        body = dict(peer=self.peers.currentText(), port=self.port.value(),
                    admin=self.admin.text().strip(), worker=self.worker.text().strip())

        def confirm(data):
            fp = data['fingerprint']
            if QMessageBox.question(
                self, '核对 SSH 主机指纹',
                f"{body['peer']}    {fp}\n\n请从可信渠道核对指纹。将创建或检查 {body['worker']}，"
                "更新 Tailscale 管理目录 ACL、systemd 配置和连接凭据，必要时安装 acl 和 Claude Code。确认部署？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                self.note('已取消部署。')
                return
            body.update(confirmed=True, fingerprint=fp, key=self.key.text(), passphrase=self.phrase.text(),
                        password=self.password.text())
            self.password.clear()
            self.phrase.clear()
            self.start(lambda: self.app.deploy(body, False), self.deployed, '部署和验证中，可能需要几分钟…',
                       '部署未完成，请检查 SSH 认证、sudo 权限、端口和 Tailscale 状态。')
        self.start(lambda: self.app.deploy(body, True), confirm, '正在获取 SSH 主机指纹…',
                   '无法核对指纹，请检查账号名、SSH 端口和 Tailscale 网络。')

    def deployed(self, result):
        self.command.setPlainText(result.get('command', ''))
        self.note(result.get('error') or '部署成功，普通账号已通过回连检查。', 'error' in result)

    # ---- Page 3: Orca 插件 ----
    def orca_page(self, layout):
        hero_card, hero_lay = make_card()
        hero_row, hbox = plain(QHBoxLayout, (16, 14, 16, 14), 14)

        self.orca_tile = QLabel(objectName='iconTile')
        self.orca_tile.setFixedSize(44, 44)
        self.orca_tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hbox.addWidget(self.orca_tile, 0, Qt.AlignmentFlag.AlignVCenter)

        meta = QVBoxLayout()
        meta.setContentsMargins(0, 0, 0, 0)
        meta.setSpacing(3)
        self.version = pill('等待检测', 'accent')
        title_line = QHBoxLayout()
        title_line.setContentsMargins(0, 0, 0, 0)
        title_line.setSpacing(10)
        title_line.addWidget(label('Orca Toolkit', 'title'))
        title_line.addWidget(self.version)
        title_line.addStretch()
        meta.addLayout(title_line)
        meta.addWidget(label('在 Orca 内管理账号、下载任务、GPU 工作流和部署，部分旧模块仅支持 Windows。', 'rowSub', wrap=True))
        hbox.addLayout(meta, 1)

        self.install = button('安装插件', self.install_plugin, True)
        self.install.setEnabled(False)
        hbox.addWidget(self.install, 0, Qt.AlignmentFlag.AlignVCenter)
        hero_lay.addWidget(hero_row)
        layout.addWidget(hero_card)

        info_card, info_lay = make_card()
        info_lay.addWidget(card_head('来源与权限声明', '安装或升级前可核对内容指纹与本机执行权限'))
        info_lay.addWidget(hairline(0))
        info_lay.addWidget(info_row('安装来源', label('随应用内置的 local-tools.toolkit', 'rowValue')))
        info_lay.addWidget(hairline(16))
        info_lay.addWidget(info_row('运行权限', label('受信任的本机进程，可访问本机文件和网络', 'rowValue')))
        info_lay.addWidget(hairline(16))
        info_lay.addWidget(info_row('声明能力', label('显示系统通知（notifications:show）', 'rowValue')))
        info_lay.addWidget(hairline(16))

        self.digest = label('检测后显示', 'rowSub')
        self.digest.setFont(mono_font(9))
        self.digest.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        info_lay.addWidget(info_row('内容指纹', self.digest))
        layout.addWidget(info_card)

        cli_card, cli_lay = make_card()
        cli_lay.addWidget(card_head('本机 Orca CLI', '自定义安装路径可手动选择 Orca 可执行文件'))
        cli_lay.addWidget(hairline(0))
        cli_row, cbox = plain(QHBoxLayout, (16, 12, 16, 12), 10)
        ctext = QVBoxLayout()
        ctext.setContentsMargins(0, 0, 0, 0)
        ctext.setSpacing(1)
        ctext.addWidget(label('Orca 可执行文件', 'rowTitle'))
        ctext.addWidget(label('需先启动 Orca 并开启插件系统', 'rowSub'))
        cbox.addLayout(ctext, 1)
        cbox.addWidget(button('选择 Orca CLI…', self.pick))
        cbox.addWidget(button('重新检测', self.detect))
        cli_lay.addWidget(cli_row)
        layout.addWidget(cli_card)

        # ---- Live Orca Toolkit (127.0.0.1:18774) Aggregation ----
        tk_card, tk_lay = make_card()
        self.tk_pill = pill('等待连接', 'muted')
        tk_lay.addWidget(card_head('Orca Toolkit 实时聚合（127.0.0.1:18774）',
                                   '统一查看远程 Claude 账号与并行下载队列', self.tk_pill))
        tk_lay.addWidget(hairline(0))
        tk_bar, tk_hbox = plain(QHBoxLayout, (16, 10, 16, 10), 8)
        self.tk_summary = label('点击「刷新套件」连接本机 Orca Toolkit。', 'rowSub', wrap=True)
        tk_hbox.addWidget(self.tk_summary, 1)
        tk_hbox.addWidget(button('刷新账号用量', self.tk_refresh_accounts))
        tk_hbox.addWidget(button('全部暂停下载', self.tk_pause_all_downloads))
        tk_hbox.addWidget(button('刷新套件', self.refresh_toolkit, True))
        tk_lay.addWidget(tk_bar)
        tk_lay.addWidget(hairline(0))
        acc_row, acc_box = plain(QHBoxLayout, (16, 10, 16, 10), 8)
        acc_box.addWidget(label('远程账号', 'rowTitle'))
        self.tk_account_combo = QComboBox()
        self.tk_account_combo.setMinimumWidth(260)
        acc_box.addWidget(self.tk_account_combo, 1)
        acc_box.addWidget(button('切换选中账号', self.tk_switch_account))
        tk_lay.addWidget(acc_row)
        tk_lay.addWidget(hairline(16))
        self.tk_downloads_view = QPlainTextEdit(objectName='codePaneReadOnly')
        self.tk_downloads_view.setReadOnly(True)
        self.tk_downloads_view.setFont(mono_font(9))
        self.tk_downloads_view.setMaximumHeight(120)
        self.tk_downloads_view.setPlainText('尚未加载下载队列。')
        tk_lay.addWidget(self.tk_downloads_view)
        layout.addWidget(tk_card)

        layout.addStretch()
        foot = QHBoxLayout()
        foot.setContentsMargins(4, 0, 4, 0)
        foot.addWidget(label('不会自动降级、覆盖开发版或强制启用已禁用的插件。', 'counts'))
        foot.addStretch()
        layout.addLayout(foot)

    def refresh_toolkit(self):
        self.start(lambda: self.app.hub.toolkit_snapshot(True, True, False),
                   self._on_toolkit_loaded, '正在读取本机 Orca Toolkit 状态…', '读取 Orca Toolkit 失败。')

    def _on_toolkit_loaded(self, data):
        self.tk_data = data
        self.tk_account_combo.clear()
        if not data.get('online'):
            set_pill(self.tk_pill, '未连接', 'warn')
            self.tk_summary.setText(data.get('error') or 'Orca Toolkit（127.0.0.1:18774）未运行。')
            self.tk_downloads_view.setPlainText('Orca Toolkit 未连接。')
            return
        set_pill(self.tk_pill, f"在线 · :{data.get('port', 18774)}", 'ok')
        mods = (data.get('status') or {}).get('modules') or {}
        mod_text = ' · '.join(f"{k}: {'开' if (v or {}).get('enabled') else '关'}" for k, v in mods.items())
        self.tk_summary.setText(mod_text or '已连接 Orca Toolkit。')
        accounts = ((data.get('accounts') or {}).get('accounts')) or []
        for a in accounts:
            tag = ' [当前]' if a.get('active') else (' [禁用]' if a.get('disabled') else '')
            self.tk_account_combo.addItem(f"{a.get('label') or a.get('name') or a.get('id')}{tag}", a.get('id'))
        if data.get('accounts_error'):
            self.tk_account_combo.addItem('不可用: ' + data['accounts_error'], '')
        jobs = ((data.get('downloads') or {}).get('jobs')) or []
        if data.get('downloads_error'):
            self.tk_downloads_view.setPlainText('下载模块错误: ' + data['downloads_error'])
        elif not jobs:
            self.tk_downloads_view.setPlainText('当前没有下载任务。')
        else:
            lines = [f"[{j.get('status')} {j.get('percent', 0)}%] {j.get('name') or j.get('source')} -> {j.get('destination', '')}"
                     for j in jobs[:12]]
            self.tk_downloads_view.setPlainText('\n'.join(lines))
        self.note('已刷新 Orca Toolkit 聚合状态。')

    def tk_refresh_accounts(self):
        self.start(lambda: self.app.hub.toolkit_action('accounts-refresh', {}),
                   lambda _r: self.refresh_toolkit(), '正在刷新远程 Claude 账号用量…', '刷新账号用量失败。')

    def tk_switch_account(self):
        aid = self.tk_account_combo.currentData()
        if not aid:
            return self.note('请先选择有效的远程账号。', True)
        self.start(lambda: self.app.hub.toolkit_action('accounts-select', {'accountId': aid}),
                   lambda _r: self.refresh_toolkit(), f'正在切换到账号 {aid}…', '切换账号失败。')

    def tk_pause_all_downloads(self):
        self.start(lambda: self.app.hub.toolkit_action('downloads-pause-all', {}),
                   lambda _r: self.refresh_toolkit(), '正在暂停全部下载任务…', '暂停下载失败。')

    # ---- Page 4: GPU Bridge Aggregation (127.0.0.1:18773) ----
    def gpu_page(self, layout):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget(objectName='page')
        vbox = QVBoxLayout(inner)
        vbox.setContentsMargins(0, 0, 4, 8)
        vbox.setSpacing(12)

        top_card, top_lay = make_card()
        self.gpu_pill = pill('等待连接', 'muted')
        top_lay.addWidget(card_head('Local GPU Bridge 聚合管理（127.0.0.1:18773）',
                                    '统一管理渲染项目、Godot / Unity 子目录、并发上限与防火墙', self.gpu_pill))
        top_lay.addWidget(hairline(0))
        bar, hbox = plain(QHBoxLayout, (16, 10, 16, 10), 8)
        self.gpu_summary = label('点击「刷新 GPU」连接本机 Local GPU Bridge。', 'rowSub', wrap=True)
        hbox.addWidget(self.gpu_summary, 1)
        hbox.addWidget(label('并发', 'rowSub'))
        self.gpu_cap = QSpinBox()
        self.gpu_cap.setRange(1, 8)
        self.gpu_cap.setValue(2)
        hbox.addWidget(self.gpu_cap)
        hbox.addWidget(button('保存并发', self.gpu_save_capacity))
        hbox.addWidget(button('防火墙检查', self.gpu_setup_firewall))
        hbox.addWidget(button('刷新 GPU', self.refresh_gpu, True))
        top_lay.addWidget(bar)
        vbox.addWidget(top_card)

        proj_card, proj_lay = make_card()
        proj_lay.addWidget(card_head('GPU 渲染项目配置', '选择已有项目编辑或直接填写新项目并保存'))
        proj_lay.addWidget(hairline(0))
        sel_row, sel_box = plain(QHBoxLayout, (16, 10, 16, 10), 8)
        self.gpu_proj_combo = QComboBox()
        self.gpu_proj_combo.currentIndexChanged.connect(self._load_selected_gpu_project)
        sel_box.addWidget(self.gpu_proj_combo, 1)
        sel_box.addWidget(button('Git 拉取', self.gpu_git_pull))
        sel_box.addWidget(button('停 Blender', self.gpu_stop_blender))
        sel_box.addWidget(button('启 Unity', self.gpu_unity_start))
        sel_box.addWidget(button('停 Unity', self.gpu_unity_stop))
        proj_lay.addWidget(sel_row)
        proj_lay.addWidget(hairline(0))

        self.gp_id = QLineEdit()
        self.gp_name = QLineEdit()
        self.gp_root = QLineEdit()
        self.gp_godot = QLineEdit('client')
        self.gp_unity = QLineEdit()
        self.gp_branch = QLineEdit('main')
        self.gp_policy = QComboBox()
        self.gp_policy.addItems(['remote_wins', 'local_review'])
        self.gp_enabled = QCheckBox('启用项目访问')
        self.gp_enabled.setChecked(True)
        self.gp_scripts = QCheckBox('允许项目脚本（GDScript / Python）')
        self.gp_git = QCheckBox('启用 Git 同步与渲染前自动拉取')
        self.gp_git.setChecked(True)
        for idx_f, (lbl, ctrl) in enumerate([
            ('项目 ID', self.gp_id), ('显示名称', self.gp_name), ('本机仓库根目录', self.gp_root),
            ('Godot 子目录', self.gp_godot), ('Unity 子目录', self.gp_unity),
            ('Git 分支', self.gp_branch), ('同步策略', self.gp_policy),
        ]):
            if idx_f:
                proj_lay.addWidget(hairline(16))
            proj_lay.addWidget(info_row(lbl, ctrl))
        proj_lay.addWidget(hairline(16))
        chk_row, chk_box = plain(QHBoxLayout, (16, 10, 16, 10), 14)
        chk_box.addWidget(self.gp_enabled)
        chk_box.addWidget(self.gp_scripts)
        chk_box.addWidget(self.gp_git)
        chk_box.addStretch()
        chk_box.addWidget(button('保存项目配置', self.gpu_save_project, True))
        proj_lay.addWidget(chk_row)
        vbox.addWidget(proj_card)

        wf_card, wf_lay = make_card()
        wf_lay.addWidget(card_head('ComfyUI 工作流与最近原生任务', '本机实时聚合只读视图'))
        wf_lay.addWidget(hairline(0))
        self.gpu_detail = QPlainTextEdit(objectName='codePaneReadOnly')
        self.gpu_detail.setReadOnly(True)
        self.gpu_detail.setFont(mono_font(9))
        self.gpu_detail.setMinimumHeight(140)
        self.gpu_detail.setPlainText('点击「刷新 GPU」加载工作流与任务状态。')
        wf_lay.addWidget(self.gpu_detail)
        vbox.addWidget(wf_card)
        vbox.addStretch()

        scroll.setWidget(inner)
        layout.addWidget(scroll, 1)

    def refresh_gpu(self):
        self.start(self.app.hub.gpu_snapshot, self._on_gpu_loaded, '正在读取本机 Local GPU Bridge 状态…', '读取 GPU Bridge 失败。')

    def _on_gpu_loaded(self, data):
        self.gpu_data = data
        self.gpu_proj_combo.blockSignals(True)
        self.gpu_proj_combo.clear()
        if not data.get('online'):
            set_pill(self.gpu_pill, '未连接', 'warn')
            self.gpu_summary.setText(data.get('error') or 'Local GPU Bridge 未运行。')
            self.gpu_detail.setPlainText('Local GPU Bridge（127.0.0.1:18773）未连接。')
            self.gpu_proj_combo.blockSignals(False)
            return
        nat = data.get('native') or {}
        set_pill(self.gpu_pill, f"在线 · :{data.get('port', 18773)}", 'ok')
        cap = nat.get('render_capacity') or {}
        if cap.get('maximum'):
            self.gpu_cap.setValue(int(cap['maximum']))
        engs = [f"{e.get('engine')}({'就绪' if e.get('installed') and e.get('network_isolated') else '未就绪'})"
                for e in (nat.get('engines') or [])]
        self.gpu_summary.setText(' · '.join(engs) or 'Local GPU Bridge 已连接。')
        projects = [p for p in (nat.get('projects') or []) if not p.get('scratch')]
        for p in projects:
            self.gpu_proj_combo.addItem(f"{p.get('name')} ({p.get('id')})", p)
        self.gpu_proj_combo.blockSignals(False)
        if projects:
            self._load_selected_gpu_project(0)
        lines = [f"ComfyUI 工作流 ({len(data.get('workflows') or [])}): " +
                 ', '.join(w.get('id', '') for w in (data.get('workflows') or [])[:12])]
        lines.append('--- 最近原生任务 ---')
        for j in (nat.get('jobs') or [])[:10]:
            lines.append(f"[{j.get('status')}] {j.get('project_id')} {j.get('engine')}/{j.get('operation')} {str(j.get('id',''))[:10]}")
        self.gpu_detail.setPlainText('\n'.join(lines))
        self.note('已刷新 Local GPU Bridge 聚合状态。')

    def _load_selected_gpu_project(self, index):
        p = self.gpu_proj_combo.itemData(index)
        if not isinstance(p, dict):
            return
        self.gp_id.setText(str(p.get('id', '')))
        self.gp_name.setText(str(p.get('name', '')))
        self.gp_root.setText(str(p.get('root', '')))
        self.gp_godot.setText(str(p.get('godot_subdir', 'client')))
        self.gp_unity.setText(str(p.get('unity_subdir', '')))
        git = p.get('git') or {}
        self.gp_branch.setText(str(git.get('branch', 'main')))
        self.gp_policy.setCurrentText(str(p.get('sync_policy', 'remote_wins')))
        self.gp_enabled.setChecked(bool(p.get('enabled', True)))
        self.gp_scripts.setChecked(bool(p.get('allow_scripts', False)))
        self.gp_git.setChecked(bool(git.get('enabled', False)))

    def gpu_save_capacity(self):
        val = int(self.gpu_cap.value())
        self.start(lambda: self.app.hub.gpu_action('render-capacity', {'maximum': val}),
                   lambda _r: self.refresh_gpu(), '正在保存渲染并发上限…', '保存并发失败。')

    def gpu_setup_firewall(self):
        self.start(lambda: self.app.hub.gpu_action('setup', {}),
                   lambda _r: self.refresh_gpu(), '正在触发本机防火墙检查…', '防火墙配置触发失败。')

    def gpu_save_project(self):
        git_on = self.gp_git.isChecked()
        payload = {
            'id': self.gp_id.text().strip(),
            'name': self.gp_name.text().strip() or self.gp_id.text().strip(),
            'root': self.gp_root.text().strip(),
            'godot_subdir': self.gp_godot.text().strip() or 'client',
            'unity_subdir': self.gp_unity.text().strip(),
            'enabled': self.gp_enabled.isChecked(),
            'sync_policy': self.gp_policy.currentText(),
            'allow_scripts': self.gp_scripts.isChecked(),
            'git': {'enabled': git_on, 'remote': 'origin', 'branch': self.gp_branch.text().strip() or 'main',
                    'auto_pull_before_render': git_on},
        }
        self.start(lambda: self.app.hub.gpu_action('project', payload),
                   lambda _r: self.refresh_gpu(), f"正在保存项目 {payload['id']}…", '保存项目配置失败。')

    def gpu_git_pull(self):
        pid = self.gp_id.text().strip()
        if not pid:
            return self.note('请先选择项目。', True)
        self.start(lambda: self.app.hub.gpu_action('git', {'project_id': pid, 'operation': 'pull'}),
                   lambda _r: self.refresh_gpu(), f'正在拉取 {pid} 最新代码…', 'Git 拉取失败。')

    def gpu_stop_blender(self):
        pid = self.gp_id.text().strip()
        if not pid:
            return self.note('请先选择项目。', True)
        self.start(lambda: self.app.hub.gpu_action('stop-blender', {'project_id': pid}),
                   lambda _r: self.refresh_gpu(), f'正在停止 {pid} 托管 Blender…', '停止 Blender 失败。')

    def gpu_unity_start(self):
        pid = self.gp_id.text().strip()
        if not pid:
            return self.note('请先选择项目。', True)
        self.start(lambda: self.app.hub.gpu_action('unity-start', {'project_id': pid}),
                   lambda _r: self.refresh_gpu(), f'正在启动 {pid} Unity…', '启动 Unity 失败。')

    def gpu_unity_stop(self):
        pid = self.gp_id.text().strip()
        if not pid:
            return self.note('请先选择项目。', True)
        self.start(lambda: self.app.hub.gpu_action('unity-stop', {'project_id': pid}),
                   lambda _r: self.refresh_gpu(), f'正在停止 {pid} Unity…', '停止 Unity 失败。')

    # ---- Page 6: Updates & Direct Server -> VPS Client Sync ----
    def sync_page(self, layout):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget(objectName='page')
        vbox = QVBoxLayout(inner)
        vbox.setContentsMargins(0, 0, 4, 8)
        vbox.setSpacing(12)

        upd_card, upd_lay = make_card()
        self.upd_pill = pill('v' + updates.VERSION, 'accent')
        upd_lay.addWidget(card_head('MCP Harbor 本机与适配器更新',
                                    '一键检查签名发布包；VPS 端 Relay 连接时自动从本机同步', self.upd_pill))
        upd_lay.addWidget(hairline(0))
        ubar, uhbox = plain(QHBoxLayout, (16, 10, 16, 10), 8)
        self.upd_status_lbl = label('点击「立即检查更新」验证最新稳定发布。', 'rowSub', wrap=True)
        uhbox.addWidget(self.upd_status_lbl, 1)
        uhbox.addWidget(button('立即检查更新', self.check_harbor_update, True))
        upd_lay.addWidget(ubar)
        vbox.addWidget(upd_card)

        sync_card, sync_lay = make_card()
        sync_lay.addWidget(card_head('直接从本机 Server 同步到 VPS Client',
                                     '免手工登录 VPS：直接推送最新 GPU MCP 插件与 Relay 并刷新 Claude 插件'))
        sync_lay.addWidget(hairline(0))
        self.sync_peer = QComboBox()
        self.sync_port = QSpinBox()
        self.sync_port.setRange(1, 65535)
        self.sync_port.setValue(22)
        self.sync_ssh_user = QLineEdit('root')
        self.sync_worker = QLineEdit('workspace')
        self.sync_key = QLineEdit()
        self.sync_key.setPlaceholderText('可选，留空自动尝试本机默认密钥 / SSH Agent')
        self.sync_password = QLineEdit()
        self.sync_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.sync_gpu_chk = QCheckBox('同步 GPU MCP 插件')
        self.sync_gpu_chk.setChecked(True)
        self.sync_relay_chk = QCheckBox('同步 Harbor Relay')
        self.sync_relay_chk.setChecked(True)
        self.sync_confirm = QCheckBox('已核实 SSH 指纹并确认从本机同步到 VPS')
        for idx_s, (lbl, ctrl) in enumerate([
            ('目标 VPS 节点', self.sync_peer), ('SSH 端口', self.sync_port),
            ('SSH 登录账号', self.sync_ssh_user), ('VPS 运行账号', self.sync_worker),
            ('SSH 私钥路径', self.sync_key), ('SSH 密码（可选）', self.sync_password),
        ]):
            if idx_s:
                sync_lay.addWidget(hairline(16))
            sync_lay.addWidget(info_row(lbl, ctrl))
        sync_lay.addWidget(hairline(16))
        opt_row, opt_box = plain(QHBoxLayout, (16, 10, 16, 10), 14)
        opt_box.addWidget(self.sync_gpu_chk)
        opt_box.addWidget(self.sync_relay_chk)
        opt_box.addWidget(self.sync_confirm)
        opt_box.addStretch()
        opt_box.addWidget(button('读取指纹', self.probe_sync))
        opt_box.addWidget(button('一键同步到 VPS', self.run_sync, True))
        sync_lay.addWidget(opt_row)
        sync_lay.addWidget(hairline(0))
        self.sync_out = QPlainTextEdit(objectName='codePaneReadOnly')
        self.sync_out.setReadOnly(True)
        self.sync_out.setFont(mono_font(9))
        self.sync_out.setMinimumHeight(110)
        self.sync_out.setPlainText('请先选择目标 VPS 节点并点击「读取指纹」。')
        sync_lay.addWidget(self.sync_out)
        vbox.addWidget(sync_card)
        vbox.addStretch()

        scroll.setWidget(inner)
        layout.addWidget(scroll, 1)

    def check_harbor_update(self):
        def run_check():
            u = self.updater_ref or updates.Updater(self.root)
            return u.check_now()
        def done(info):
            set_pill(self.upd_pill, f"v{info['version']} · 最新 v{info.get('latest', info['version'])}", 'ok' if info.get('ready') else 'accent')
            self.upd_status_lbl.setText(info.get('status', ''))
            self.note(info.get('status', '更新检查完成。'))
        self.start(run_check, done, '正在检查最新签名发布…', '检查更新失败。')

    def refresh_sync_peers(self):
        def load():
            return self.app.state(True)
        def done(d):
            self.sync_peer.clear()
            for p in d.get('peers') or []:
                self.sync_peer.addItem(p)
            if d.get('peer'):
                self.sync_peer.setCurrentText(d['peer'])
        self.start(load, done, '正在检测 Tailscale 私网节点…', '检测 Tailscale 节点失败。')

    def probe_sync(self):
        body = {'peer': self.sync_peer.currentText(), 'port': int(self.sync_port.value()),
                'ssh_user': self.sync_ssh_user.text().strip(), 'worker': self.sync_worker.text().strip()}
        self.sync_fingerprint = ''
        self.sync_confirm.setChecked(False)
        def done(r):
            self.sync_fingerprint = r['fingerprint']
            self.sync_out.setPlainText('SSH 主机指纹：\n' + r['fingerprint'])
            self.note('已读取目标 VPS 指纹，核对无误后勾选确认即可同步。')
        self.start(lambda: self.app.hub.probe_vps_sync(body), done, '正在读取目标 VPS 指纹…', '读取 SSH 指纹失败。')

    def run_sync(self):
        if not self.sync_fingerprint or not self.sync_confirm.isChecked():
            return self.note('请先读取并确认 SSH 主机指纹。', True)
        body = {
            'peer': self.sync_peer.currentText(), 'port': int(self.sync_port.value()),
            'ssh_user': self.sync_ssh_user.text().strip(), 'worker': self.sync_worker.text().strip(),
            'fingerprint': self.sync_fingerprint, 'confirmed': True,
            'key': self.sync_key.text().strip(), 'password': self.sync_password.text(),
            'sync_gpu': self.sync_gpu_chk.isChecked(), 'sync_relay': self.sync_relay_chk.isChecked(),
        }
        self.sync_password.clear()
        self.sync_fingerprint = ''
        self.sync_confirm.setChecked(False)
        def done(r):
            self.sync_out.setPlainText(json.dumps(r, ensure_ascii=False, indent=2))
            self.note('已直接从本机同步最新 MCP 工具到 VPS 客户端。')
        self.start(lambda: self.app.hub.sync_vps_client(body, gateway.GPU, gateway.HERE),
                   done, '正在同步最新 MCP 工具到 VPS 客户端…', '同步到 VPS 失败。')

    def pick(self):
        path, _ = QFileDialog.getOpenFileName(self, '选择可信的 Orca CLI 可执行文件')
        if path:
            self.toolkit.exe = path
            self.detect()

    def detect(self):
        self.review = None
        self.install.setEnabled(False)
        set_pill(self.version, '检测中…', 'accent')
        self.digest.setText('检测中…')
        self.start(self.toolkit.detect, self.detected, '正在检查本机 Orca 和插件权限…', '检测失败，请检查 Orca CLI 版本。')

    def detected(self, info):
        self.review = info
        ver_text = f"内置 v{info['version']} / 本机 " + ('v' + info['current'] if info['current'] else '未安装')
        set_pill(self.version, ver_text, 'ok' if not info['upgrade'] and info['current'] else 'accent')
        self.digest.setText(info['digest'] or '—')
        self.install.setText('升级插件' if info['current'] else '安装插件')
        self.install.setEnabled(info['upgrade'])
        notes = {'pending': '请在 Orca 中核对并重新授权插件。', 'disabled': '插件已禁用，请在 Orca 中手动启用。',
                 'missing': '已找到 Orca，可以安装内置插件。'}
        self.note(notes.get(info['status'], '有新版本可用。' if info['upgrade'] else '本机版本已核对。插件状态 ' + str(info['status'])))

    def install_plugin(self):
        info = self.review
        if not info or not info['upgrade']:
            return
        answer = QMessageBox.question(
            self, '确认信任并安装',
            f"Orca Toolkit v{info['version']}\n{info['digest']}\n\n允许插件以当前用户权限运行本机代码、"
            "访问文件和网络并显示系统通知？升级会替换已安装的插件文件。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.install.setEnabled(False)
            self.start(lambda: self.toolkit.install(info), self.detected, '正在安装并核对版本…', '安装未完成，请重新检测。')

    def stop_service(self):
        if self.app.listener:
            self.app.listener.shutdown()
            self.app.listener.server_close()
        if not self.app.state()['sample']:
            self.app.backend.close()

    def closeEvent(self, event):
        if self.job:
            self.note('请等待当前操作完成再关闭。')
            event.ignore()
            return
        self.stop_service()
        event.accept()


def main():
    smoke = '--smoke-test' in sys.argv
    theme_override = None
    if '--theme' in sys.argv:
        idx = sys.argv.index('--theme')
        if idx + 1 < len(sys.argv) and sys.argv[idx + 1] in THEMES:
            theme_override = sys.argv[idx + 1]

    updater = updates.Updater(Path.home()/'.private-mcp')

    def launch(command):
        try:
            subprocess.Popen(command, env=updates.environment())
            return True
        except OSError:
            return False

    if not smoke:
        pending = updater.pending()
        if pending and launch(pending):
            return 0
    if smoke:
        os.environ['QT_QPA_PLATFORM'] = 'offscreen'
    qt = QApplication([sys.argv[0]])
    if smoke and os.name == 'nt':
        QFontDatabase.addApplicationFont(str(Path(os.environ['WINDIR'])/'Fonts/msyh.ttc'))
    if sys.platform == 'win32':
        font = qt.font()
        font.setFamily('Microsoft YaHei UI')
        qt.setFont(font)
    qt.setStyle('Fusion')
    with tempfile.TemporaryDirectory(prefix='harbor-') as temp:
        root = Path(temp) if smoke else Path.home()/'.private-mcp'
        source = bundle.extract(temp)
        window = Window(source, root, smoke, theme_override=theme_override)
        window.updater_ref = updater

        def version_status():
            window.release.setText('v' + updates.VERSION + ' · ' + updater.status)
            if updater.ready and not window.job and window.app.state()['sample'] and not qt.activeModalWidget():
                if launch(updater.ready):
                    window.close()
                else:
                    updater.ready = None
                    updater.status = '启动失败，保留当前版本'

        version_status()
        if not smoke:
            updater.start()
            window.stats.timeout.connect(version_status)
            qt.aboutToQuit.connect(updater.stop.set)
        window.show()
        if smoke:
            assert os.environ.get('HARBOR_EXPECTED_VERSION', updates.VERSION) == updates.VERSION
            assert updates.client_update(gateway.HERE, 0)
            from transport import paramiko_module
            paramiko_module()
            for file in (gateway.HERE/'provision.py', gateway.HERE/'relay.py', gateway.GPU/'plugin/tailnet.py'):
                compile(file.read_bytes(), file.name, 'exec')
            assert json.loads((source/'orca-plugin.json').read_bytes())['id'] == 'toolkit'
            assert (source/'main.mjs').is_file()
            assert json.loads(window.output.toPlainText()) == {'status': 'ready', 'count': 3}
            out_dir = None
            if '--screenshots' in sys.argv:
                sidx = sys.argv.index('--screenshots')
                if sidx + 1 < len(sys.argv) and not sys.argv[sidx + 1].startswith('-'):
                    out_dir = Path(sys.argv[sidx + 1])
                    out_dir.mkdir(parents=True, exist_ok=True)
                else:
                    out_dir = Path('.')
            for index in range(len(window._pages)):
                window.select(index)
                qt.processEvents()
                if out_dir is not None:
                    window.grab().save(str(out_dir/f'harbor-{index}.png'))
            window.select(0)
            window.example()
            qt.processEvents()
            window.tool_choices['sample_status'].setCurrentIndex(1)
            window.apply()
            qt.processEvents()
            assert window.app.rules == {'sample_status': 'summary'}
            assert 'sample_status' in window.schema_code.toPlainText()
            if out_dir is not None:
                window.grab().save(str(out_dir/'harbor-light-active.png'))
                window.set_theme('dark', persist=False)
                qt.processEvents()
                window.grab().save(str(out_dir/'harbor-dark-active.png'))
                window.select(2)
                qt.processEvents()
                window.grab().save(str(out_dir/'harbor-dark-deploy.png'))
                window.set_theme('light', persist=False)
                window.select(0)
                qt.processEvents()
            else:
                window.set_theme('dark', persist=False)
                qt.processEvents()
                window.set_theme('light', persist=False)
                qt.processEvents()
            window.connect_service()
            assert not window.app.rules
            window.close()
            return 0
        return qt.exec()


if __name__ == '__main__':
    sys.exit(main())
