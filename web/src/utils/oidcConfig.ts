export type OidcEditableConfig = {
  enabled: boolean;
  tenantId: string;
  clientId: string;
  publicBaseUrl: string;
  certThumbprint: string;
};

export function oidcConfigChanged(
  saved: OidcEditableConfig | null,
  draft: OidcEditableConfig,
  applicationUrl: string,
): boolean {
  if (!saved) return false;
  return draft.enabled !== saved.enabled
    || draft.tenantId !== saved.tenantId
    || draft.clientId !== saved.clientId
    || applicationUrl !== saved.publicBaseUrl
    || draft.certThumbprint !== saved.certThumbprint;
}

export function oidcConfigComplete(config: OidcEditableConfig | null): boolean {
  return !!config?.tenantId.trim()
    && !!config.clientId.trim()
    && !!config.publicBaseUrl.trim()
    && !!config.certThumbprint.trim();
}
