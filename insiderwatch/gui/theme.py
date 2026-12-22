"""Кольори та стилі інтерфейсу."""
from __future__ import annotations

PAGE = "#f4f4f1"
SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK2 = "#52514e"
MUTED = "#898781"
GRID = "#e1e0d9"
AXIS = "#c3c2b7"
BLUE = "#2a78d6"
ORANGE = "#eb6834"
NAV = "#1f2a37"

# Рівні критичності: колір завжди супроводжується підписом.
SEV_COLOR = {"medium": "#fab219", "high": "#ec835a", "critical": "#d03b3b", "none": "#c3c2b7"}
SEV_TEXT = {"medium": INK, "high": "#ffffff", "critical": "#ffffff", "none": INK}
SEV_UA = {"medium": "середній", "high": "високий", "critical": "критичний", "none": "норма"}
SEV_ORDER = ["critical", "high", "medium"]

ROLE_UA = {"teller": "операціоніст", "credit_officer": "кредитний інспектор",
           "back_office": "операційний відділ", "manager": "керівник відділення",
           "compliance": "комплаєнс", "it_admin": "адміністратор"}

SCENARIO_UA = {
    "data_snooping": "масовий перегляд чужих клієнтів",
    "slow_snooping": "перегляд чужих клієнтів потроху протягом тижня",
    "off_hours": "нічна сесія з платежами",
    "mass_export": "вивантаження великих обсягів даних",
    "structuring": "платежі трохи нижче порога фінмоніторингу",
    "self_approval": "платіж створено і підтверджено однією особою",
    "dormant_abuse": "платіж із розблокованого неактивного рахунку",
    "account_takeover": "підбір пароля і вхід із чужої робочої станції",
    "admin_abuse": "масова вибірка з БД і скидання паролів",
}

QSS = f"""
QMainWindow, QWidget#page {{ background: {PAGE}; }}
QWidget {{ color: {INK}; font-size: 10pt; }}
QListWidget#nav {{ background: {NAV}; border: none; outline: none; padding-top: 8px; }}
QListWidget#nav::item {{ color: #c9d1db; padding: 12px 18px; border-left: 3px solid transparent; }}
QListWidget#nav::item:selected {{ color: #ffffff; background: #2c3b4d; border-left: 3px solid {BLUE}; }}
QListWidget#nav::item:hover {{ background: #273545; }}
QLabel#brand {{ background: {NAV}; color: #ffffff; font-size: 13pt; font-weight: 600; padding: 18px 18px 4px 18px; }}
QLabel#brandSub {{ background: {NAV}; color: #8fa0b3; font-size: 8.5pt; padding: 0 18px 12px 18px; }}
QWidget#side {{ background: {NAV}; }}
QLabel#sideUser {{ background: {NAV}; color: #c9d3de; font-size: 9pt; padding: 2px 2px 4px 2px; }}
QPushButton#sideButton {{ background: {NAV}; color: #c9d3de; border: 1px solid #3a4a5c; border-radius: 6px; padding: 5px 10px; text-align: left; }}
QPushButton#sideButton:hover {{ background: #2a3a4c; color: #ffffff; }}
QComboBox#mode {{ background: #2c3b4d; color: #ffffff; border: 1px solid #3d4f65; border-radius: 6px; padding: 6px 8px; font-size: 9pt; }}
QComboBox#mode QAbstractItemView {{ background: #2c3b4d; color: #ffffff; selection-background-color: {BLUE}; }}
QLabel#h1 {{ font-size: 16pt; font-weight: 600; }}
QLabel#sub {{ color: {INK2}; }}
QFrame#card {{ background: {SURFACE}; border: 1px solid {GRID}; border-radius: 8px; }}
QLabel#kpiValue {{ font-size: 20pt; font-weight: 600; }}
QLabel#kpiName {{ color: {INK2}; font-size: 9pt; }}
QLabel#cardTitle {{ font-weight: 600; font-size: 10.5pt; }}
QTableView, QTableWidget {{ background: {SURFACE}; border: 1px solid {GRID}; border-radius: 6px;
    gridline-color: {GRID}; selection-background-color: #d6e6fa; selection-color: {INK}; }}
QHeaderView::section {{ background: #eeeeea; color: {INK2}; border: none; border-bottom: 1px solid {GRID};
    padding: 6px 8px; font-weight: 600; }}
QPushButton {{ background: {SURFACE}; border: 1px solid {AXIS}; border-radius: 6px; padding: 7px 14px; }}
QPushButton:hover {{ background: #eeeeea; }}
QPushButton:disabled {{ color: {MUTED}; }}
QPushButton#primary {{ background: {BLUE}; color: #ffffff; border: 1px solid {BLUE}; font-weight: 600; }}
QPushButton#primary:hover {{ background: #256abf; }}
QPushButton#primary:disabled {{ background: #9ec5f4; border-color: #9ec5f4; }}
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {{ background: {SURFACE}; border: 1px solid {AXIS};
    border-radius: 6px; padding: 5px 8px; min-height: 20px; }}
QTextBrowser, QPlainTextEdit {{ background: {SURFACE}; border: 1px solid {GRID}; border-radius: 6px; padding: 6px; }}
QGroupBox {{ background: {SURFACE}; border: 1px solid {GRID}; border-radius: 8px; margin-top: 14px;
    padding: 14px 12px 12px 12px; font-weight: 600; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 4px; }}
QStatusBar {{ background: {SURFACE}; color: {INK2}; border-top: 1px solid {GRID}; }}
"""
