/**
 * The asset a finding is filed under for per-host grouping: the affectedAsset itself, or for the
 * "host (label)" shape - one finding per technology (TECH_*), breach, listed IP or leaked file on
 * the same host - just the host. Mirrors the backend's affectedAsset filter (exact match plus
 * "asset (label)"), so the subdomains list counts the same findings the subdomain detail page
 * shows. Other shapes (host:port, "host: cookie", URLs) are left as they are, same as that filter.
 */
export function findingAssetHost(affectedAsset: string): string {
  const labelStart = affectedAsset.indexOf(" (");
  return labelStart > 0 && affectedAsset.endsWith(")") ? affectedAsset.slice(0, labelStart) : affectedAsset;
}
