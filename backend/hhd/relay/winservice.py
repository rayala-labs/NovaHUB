"""Windows service host for the separately packaged Nova Hub Relay."""
from __future__ import annotations

import asyncio
import os
import sys

from .runner import DEFAULT_DATA, build

try:  # pragma: no cover - Windows only
    import servicemanager
    import win32service
    import win32serviceutil
except ImportError:  # pragma: no cover
    win32serviceutil = None

SERVICE_NAME = "NovaHubRelay"


if win32serviceutil is not None:  # pragma: no cover
    class NovaHubRelayService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = "Nova Hub Relay"
        _svc_description_ = "Collects fixed read-only infrastructure profiles for Nova Hub."

        def __init__(self, args):
            super().__init__(args)
            self.loop = None
            self.stop = None

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if self.loop is not None and self.stop is not None:
                self.loop.call_soon_threadsafe(self.stop.set)

        def SvcDoRun(self):
            servicemanager.LogInfoMsg("NovaHubRelay starting")
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            self.stop = asyncio.Event()
            _state, runner = build(os.environ.get("HHD_RELAY_DATA", DEFAULT_DATA))
            self.loop.run_until_complete(runner.run(self.stop))
            self.loop.close()
            servicemanager.LogInfoMsg("NovaHubRelay stopped")


def main():  # pragma: no cover
    if win32serviceutil is None:
        print("pywin32 is not installed; use the signed Nova Hub Relay installer.", file=sys.stderr)
        return 2
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(NovaHubRelayService)
        servicemanager.StartServiceCtrlDispatcher()
        return 0
    win32serviceutil.HandleCommandLine(NovaHubRelayService)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
