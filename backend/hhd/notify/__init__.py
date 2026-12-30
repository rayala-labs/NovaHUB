"""Outbound notifications: Monitoring health engine and Microsoft Teams webhooks."""
from . import monitoring as monitoring  # tests / legacy import path
from .monitoring import Notifier

__all__ = ["Notifier", "monitoring", "monitoring"]