"""Assembled Horizon broker client."""
from .client import ActionsDisabled, HorizonError  # noqa: F401
from .client_inventory import InventoryMixin
from .client_people import PeopleMixin


class HorizonBrokerClient(InventoryMixin, PeopleMixin):
    pass
