"""Response shapes (camelCase, nulls included, fixed field order) for the Horizon views."""
from __future__ import annotations

import ast


def _maker(fields: str):
    names = [f.strip() for f in fields.split(",") if f.strip()]
    defaults = {}
    for n in names:
        if "=" in n:
            k, v = n.split("=", 1)
            defaults[k.strip()] = ast.literal_eval(v.strip())
    keys = [n.split("=")[0].strip() for n in names]

    def make(*args, **kw):
        d = {}
        for i, k in enumerate(keys):
            if i < len(args):
                d[k] = args[i]
            elif k in kw:
                d[k] = kw[k]
            elif k in defaults:
                d[k] = defaults[k]
            else:
                raise TypeError(f"missing field {k}")
        extra = set(kw) - set(keys)
        if extra:
            raise TypeError(f"unknown fields {extra}")
        return d
    make.keys = keys
    return make


Session = _maker("id, userName, userId, desktopName, machineName, poolName, sessionState, sessionType, clientName, agentVersion, "
                 "startTime, disconnectTime, brokeringTime, podName=None, podId=None, isRemote=False, farmId=None, rdsServerId=None, "
                 "desktopPoolId=None, globalEntitlement=None, protocol=None, duration=None, idle=None, clientAddress=None, "
                 "clientVersion=None, clientOs=None, gatewayHost=None, gatewayAddress=None, gatewayLocation=None, gatewayDomain=None, "
                 "machineId=None")
Person = _maker("id, loginName, name, displayName, domain, email, phone, group, description")
Entitlement = _maker("kind, id, name, displayName, directMatch, sourcePath, matchedVia=None")
Machine = _maker("id, name, dnsName, state, type, operatingSystem, desktopPoolId, userName, agentVersion, containedIn, poolName=None, "
                 "inMaintenanceMode=None, hostName=None, powerState=None, operatingSystemArchitecture=None, agentBuildNumber=None, "
                 "vcenterPath=None, pairingState=None, messageSecurityMode=None")
Pool = _maker("id, name, displayName, type, source, enabled, maximumCount, userAssignment, sessionType=None, description=None, "
              "provisioningStatus=None, deleteInProgress=None, cloudManaged=None")
AppPool = _maker("id, name, displayName, farmId, executablePath, enabled, farmName=None, description=None, publisher=None, version=None, "
                 "categoryFolderName=None, defaultDisplayProtocol=None")
PoolCapacity = _maker("totalMachines, connected, available, disconnected, maintenance, error, provisioning, poweredOn, poweredOff, activeSessions")
EntitlementPrincipal = _maker("sid, name=None, kind=None")
GeInfo = _maker("id=None, name=None, displayName=None, scope=None, defaultDisplayProtocol=None, description=None")
GeSiblingPool = _maker("id=None, label=None, type=None, source=None, connected=None, totalMachines=None, defaultProto=None, description=None")
AgeMemberPool = _maker("id=None, displayName=None, name=None, publisher=None, version=None, enabled=None, farmName=None, farmId=None, "
                       "executablePath=None, isCurrent=False")
PoolDetail = _maker("pool, capacity, entitlementCount=None, defaultDisplayProtocol=None, allowedDisplayProtocols=None, powerPolicy=None, "
                    "sessionType=None, multiSessionPerUser=None, disconnectTimeoutPolicy=None, deleteAfterLogoff=None, allowUserReset=None, "
                    "htmlAccess=None, globalEntitlementId=None, globalEntitlementName=None, sampleMachines=None, note=None, "
                    "entitlementPrincipals=None, globalEntitlement=None, geSiblingPools=None, geSiblingSummary=None")
MachineDetail = _maker("machine, memoryDisplay=None, diskDisplay=None, networkDisplay=None, connectionServers=None, activeSessionCount=None, note=None, "
                       "sessions=None, networks=None, vCenterId=None, cpuCount=None, vCenterName=None, vmMoref=None, vcInstanceUuid=None, "
                       "assignedUsers=None")
AppDetail = _maker("application, description=None, publisher=None, version=None, categoryFolderName=None, defaultDisplayProtocol=None, "
                   "allowUserToChooseProtocol=None, htmlAccess=None, cloudManaged=None, entitlementCount=None, inventoryPath=None, note=None, "
                   "applicationGlobalEntitlement=None, ageMemberPools=None, ageMemberSummary=None, entitlementPrincipals=None")
Farm = _maker("id, name, displayName, type, source, enabled, rdsServerCount, maximumSessions, description")
AuditEvent = _maker("id, time, module, eventType, severity, message, userName, userId, machineName, deskPoolName, pod=None, podId=None, timeMs=None")
MonitorItem = _maker("kind, id, name, status, details, numMachines=None, numSessions=None, numConnectedSessions=None, capacityPercent=None")
RemoteProcess = _maker("processId, name, createTime, cpu, memory, disk, commandLine=None, userName=None")
CpaPod = _maker("id, name, siteId, localPod, description, authState=None, brokerUrl=None, authError=None, siteName=None")
CpaFederation = _maker("guid, name, localPodId, status, pods")
GroupCatalogEntry = _maker("id, name, displayName, domain, loginName, globalEntitlements, isVdiRds")
GroupCatalogResult = _maker("groups, resolveFailures, skippedUserSids, skippedUnknown, note, elapsedMs=None, sidCount=None, cacheHits=None, parallelism=None")
UserProfileProbe = _maker("product, status, message, path, roots, entries, extra")
CpaPodLoginResponse = _maker("ok, podId, podName, baseUrl, authState, failureKind, statusCode, errorMessage, resolvedPodId, resolvedPodName")
SlowDiagFinding = _maker("area, value, assessment")
SlowSessionDiagnostic = _maker("headline, uxScore, uxLabel, meaning, nextStep, findings, displayProtocol, historicalSample, values=None, series=None, "
                               "collectedAtMs=None, source=None, unavailable=None")
ScreenConnectLaunch = _maker("mode, url, clientGuid, machineName, links=None")
AdHealthCheck = _maker("name, severity, detail, status=None")
AdHealthReport = _maker("probed, domainController, userDn, error, checks, probedAtUtc, worstSeverity, summary")
UserGroupName = _maker("sid, name")
AdConnectivity = _maker("healthy, domain, domainController, defaultNamingContext, error, probedAtUtc, severity, detail=None, operatorIdentity=None")
SessionConnectivity = _maker("summary, clientName, clientAddress, clientOs, clientVersion, protocol, gatewayHost, gatewayAddress, pathHint, "
                             "pathKind=None, gatewayLocation=None, gatewayDomain=None, connectionServer=None, podName=None, agentVersion=None, "
                             "sessionType=None")
SessionDetail = _maker("sessionId, connectivity, metrics, topProcesses, note, fsLogix=None, openFilesDiagnose=None, machineDetail=None, observation=None")


def iso_utc(d) -> str:
    """DateTimeOffset JSON: 2026-10-31T21:03:04.1234567+00:00."""
    s = d.isoformat()
    return s
