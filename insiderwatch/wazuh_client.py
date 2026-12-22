"""Сумісність: клієнт Wazuh тепер у модулі siem_client разом із клієнтом Elastic."""
from .siem_client import SiemError, WazuhClient, WazuhError  # noqa: F401
