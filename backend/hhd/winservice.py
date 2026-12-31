"""Windows service host (pywin32) for installs without NSSM.

deploy/Install-NovaHub.ps1 registers it with:
    <venv>\\Scripts\\python.exe -m hhd.winservice --startup delayed install
Settings come from the service's Environment registry value (HHD_SERVICE=1, HHD_PORT, HHD_CONFIG, ...), the same as under NSSM.
"""
from __future__ import annotations

import logging
import os
import sys
import threading

from hhd.branding import PRODUCT_DESCRIPTION, PRODUCT_NAME
from hhd.server import build_server

try:  # pragma: no cover - Windows only
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil
except ImportError:  # pragma: no cover
    win32serviceutil = None

SERVICE_NAME = os.environ.get("HHD_SERVICE_NAME", "NovaHub")


if win32serviceutil is not None:  # pragma: no cover
    class NovaHubService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = PRODUCT_NAME
        _svc_description_ = PRODUCT_DESCRIPTION

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)
            self.server = None

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=20000)
            if self.server is not None:
                self.server.should_exit = True
            win32event.SetEvent(self.stop_event)

        def SvcDoRun(self):
            servicemanager.LogInfoMsg(f"{SERVICE_NAME} starting")
            self.server = build_server()
            t = threading.Thread(target=self.server.run, daemon=True)
            t.start()
            win32event.WaitForSingleObject(self.stop_event, win32event.INFINITE)
            t.join(12)
            servicemanager.LogInfoMsg(f"{SERVICE_NAME} stopped")
            # A check still waiting on an unreachable server would keep the process alive after the service has stopped.
            # Stopped is reported first, so Windows sees a normal stop and doesn't restart the service.
            logging.shutdown()
            self.ReportServiceStatus(win32service.SERVICE_STOPPED)
            os._exit(0)



def main():  # pragma: no cover
    if win32serviceutil is None:
        print("pywin32 is not installed in this environment; install it from the wheelhouse or use NSSM.", file=sys.stderr)
        return 2
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(NovaHubService)
        servicemanager.StartServiceCtrlDispatcher()
        return 0
    win32serviceutil.HandleCommandLine(NovaHubService)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
