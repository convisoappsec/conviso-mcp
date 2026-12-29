import { isIP } from 'node:net';

// Host inventory takes a single literal address. Never resolve names or expand ranges.
export function validateHostAddress(value) {
  const address = typeof value === 'string' ? value.trim() : '';
  if (address.includes('%') || !isIP(address)) {
    throw new TypeError('Expected one IPv4 or IPv6 address without a port, prefix or zone ID.');
  }
  return address;
}

// Validate the whole field before any inventory write. Preserve first-seen order.
export function parseHostAddresses(value) {
  const entries = typeof value === 'string' ? value.split(/[,\s]+/).filter(Boolean) : [];
  if (!entries.length) throw new TypeError('Provide at least one host address.');
  const hosts = new Map();
  for (const entry of entries) {
    const address = validateHostAddress(entry);
    const key = isIP(address) === 6 ? new URL(`http://[${address}]/`).hostname : address;
    if (!hosts.has(key)) hosts.set(key, address);
  }
  return [...hosts.values()];
}

export function buildHostInput(args) {
  return {
    companyId: args.company_id,
    targets: parseHostAddresses(args.addresses).join('\n'),
    exclusions: null,
    networkZone: args.network_zone ?? null,
    expand: false,
    businessImpact: args.business_impact,
    exploitability: args.exploitability,
    dataClassification: args.data_classification ?? [],
    assetsTagList: args.tags ?? [],
  };
}

const fields = 'id state total createdCount failure';

export function createHost(gql, args) {
  return gql.execute(`mutation CreateNetworkAssets($input: CreateNetworkAssetsInput!) {
    createNetworkAssets(input: $input) {
      operation { ${fields} }
      errors
    }
  }`, { input: buildHostInput(args) });
}

export function getHostOperation(gql, id) {
  return gql.execute(`query NetworkAssetOperation($id: ID!) {
    networkAssetOperation(id: $id) { ${fields} }
  }`, { id });
}
