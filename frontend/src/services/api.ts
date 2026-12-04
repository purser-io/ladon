// API client for the Ladon backend.

// Empty string means same-origin (the Go server serves the UI); unset means local dev.
const BACKEND_URL: string = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:8080'
export const BACKEND_BASE_URL = BACKEND_URL
export const API_BASE_URL = `${BACKEND_URL}/api`
export const V1_BASE_URL = `${BACKEND_URL}/v1`

// Session token written by AuthContext.
export const getAuthToken = (): string => localStorage.getItem('auth_token') || ''

// Username of the signed-in user, used as the default namespace.
export const currentUsername = (): string => {
  try {
    const raw = localStorage.getItem('auth_user')
    return raw ? JSON.parse(raw).username || '' : ''
  } catch {
    return ''
  }
}

// Headers for authenticated requests. Omits Authorization when signed out.
export const authHeaders = (extra: Record<string, string> = {}): Record<string, string> => {
  const token = getAuthToken()
  return token ? { Authorization: `Bearer ${token}`, ...extra } : { ...extra }
}

export interface ApiResponse<T = unknown> {
  data?: T
  error?: string
  status: number
}

async function request<T>(url: string, init: RequestInit = {}): Promise<ApiResponse<T>> {
  try {
    const response = await fetch(url, {
      ...init,
      headers: authHeaders({ ...(init.body && typeof init.body === 'string' ? { 'Content-Type': 'application/json' } : {}), ...(init.headers as Record<string, string>) }),
    })
    if (response.status === 204) return { status: 204 }
    const text = await response.text()
    let data: unknown = undefined
    try {
      data = text ? JSON.parse(text) : undefined
    } catch {
      data = text
    }
    if (!response.ok) {
      const message = (data as { error?: string })?.error || `Request failed (${response.status})`
      return { error: message, status: response.status }
    }
    return { data: data as T, status: response.status }
  } catch (error) {
    return { error: error instanceof Error ? error.message : 'Network error', status: 0 }
  }
}

export type RepoType = 'model' | 'dataset' | 'space'
export const REPO_TYPES: RepoType[] = ['model', 'dataset', 'space']
export const typePlural = (t: RepoType) => `${t}s`

export interface Repository {
  id: string
  name: string
  namespace: string
  type: RepoType
  private: boolean
  /** When non-empty, only members of these groups (and admins) have access. */
  groups?: string[]
  /** Set when the repository is a cached copy from a remote. */
  source?: string
  cached?: boolean
  syncedAt?: string
  description?: string
  sha: string
  createdAt: string
  lastModified: string
}

export interface RepoSibling {
  rfilename: string
  size: number
  lfs?: { oid: string; size: number }
}

export interface RepositoryInfo extends Repository {
  siblings: RepoSibling[]
  fileCount: number
  usedStorage: number
  author: string
}

export interface TreeEntry {
  type: 'file' | 'directory'
  path: string
  oid: string
  size: number
  lfs?: { oid: string; size: number }
  /** Remote repositories only: whether the file is already on disk. */
  cached?: boolean
}

export interface CreateRepositoryInput {
  name: string
  namespace?: string
  type: RepoType
  private?: boolean
  description?: string
}

export const repoAPI = {
  /** All repositories the caller may see, optionally one type. */
  list: async (type?: RepoType): Promise<ApiResponse<Repository[]>> => {
    const url = new URL(`${API_BASE_URL}/repositories`, window.location.origin)
    if (type) url.searchParams.set('type', type)
    const res = await request<{ items: Repository[] }>(url.toString())
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },

  get: async (type: RepoType, namespace: string, name: string): Promise<ApiResponse<RepositoryInfo>> =>
    request<RepositoryInfo>(`${API_BASE_URL}/${typePlural(type)}/${namespace}/${name}`),

  tree: async (type: RepoType, namespace: string, name: string): Promise<ApiResponse<TreeEntry[]>> =>
    request<TreeEntry[]>(`${API_BASE_URL}/${typePlural(type)}/${namespace}/${name}/tree/main?recursive=true`),

  create: async (input: CreateRepositoryInput): Promise<ApiResponse<Repository>> =>
    request<Repository>(`${API_BASE_URL}/repos/create`, {
      method: 'POST',
      body: JSON.stringify({
        name: input.name,
        organization: input.namespace || currentUsername(),
        type: input.type,
        private: input.private || false,
        description: input.description || '',
      }),
    }),

  setVisibility: async (type: RepoType, namespace: string, name: string, isPrivate: boolean): Promise<ApiResponse<{ private: boolean }>> =>
    request(`${API_BASE_URL}/${typePlural(type)}/${namespace}/${name}/settings`, {
      method: 'PUT',
      body: JSON.stringify({ private: isPrivate }),
    }),

  /** Admin only: restrict the repository to the given groups (empty list = everyone with the scope). */
  setGroups: async (type: RepoType, namespace: string, name: string, groups: string[]): Promise<ApiResponse<Repository>> =>
    request<Repository>(`${API_BASE_URL}/repositories/${namespace}/${name}/groups?type=${type}`, {
      method: 'PUT',
      body: JSON.stringify({ groups }),
    }),

  /** Admin only: drop a cached remote repository so it is fetched again on next use. */
  evict: async (type: RepoType, namespace: string, name: string): Promise<ApiResponse> =>
    request(`${API_BASE_URL}/repositories/${namespace}/${name}?type=${type}`, { method: 'DELETE' }),

  remove: async (type: RepoType, namespace: string, name: string): Promise<ApiResponse> =>
    request(`${API_BASE_URL}/repos/${type}/${namespace}/${name}`, { method: 'DELETE' }),

  deleteFile: async (type: RepoType, namespace: string, name: string, path: string): Promise<ApiResponse> =>
    request(`${API_BASE_URL}/${typePlural(type)}/${namespace}/${name}/files/${path}`, { method: 'DELETE' }),

  /** Direct download URL for a file; carries the session token for private repos. */
  fileUrl: (type: RepoType, namespace: string, name: string, path: string, download = true): string => {
    const base = `${API_BASE_URL}/${typePlural(type)}/${namespace}/${name}/resolve/main/${path.split('/').map(encodeURIComponent).join('/')}`
    const params = new URLSearchParams()
    if (download) params.set('download', 'true')
    const token = getAuthToken()
    if (token) params.set('token', token)
    const qs = params.toString()
    return qs ? `${base}?${qs}` : base
  },

  /** Raw-body upload used by the "download from HuggingFace" flow. */
  uploadRaw: async (type: RepoType, namespace: string, name: string, path: string, body: ArrayBuffer): Promise<ApiResponse> =>
    request(`${API_BASE_URL}/upload/${type}/${namespace}/${name}/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body,
    }),
}

export type RemoteType = 'huggingface' | 'apt' | 'pypi'

export interface Remote {
  name: string
  type: RemoteType
  url: string
  tokenSet: boolean
  enabled: boolean
  offline?: boolean
  description?: string
  metadataTTL: number
  priority: number
  syncInterval: number
  syncPrefetch: boolean
  mirror?: APTMirror | null
  createdAt: string
  updatedAt: string
  cache?: { repositories: number; files: number; bytes: number }
  sync?: RemoteSyncReport
}

export interface APTMirror {
  suites: string[]
  flat?: boolean
  components?: string[]
  architectures?: string[]
  keepKernels?: number
  keepVersions?: number
  concurrency?: number
}

export interface MirrorResult {
  suites: number
  indexes: number
  packages: number
  present: number
  downloaded: number
  bytes: number
  totalBytes: number
  excluded: number
  blocked?: number
  pruned: number
  failed: number
}

export interface RemoteSyncReport {
  remote: string
  trigger?: 'manual' | 'scheduled'
  running: boolean
  startedAt?: string
  finishedAt?: string
  phase?: string
  done: number
  total: number
  checked: number
  updated: number
  unchanged: number
  removed: number
  failed: number
  prefetched: number
  bytes: number
  errors?: string[]
  error?: string
  nextAt?: string
  mirror?: MirrorResult
}

export interface RemoteInput {
  name: string
  type?: RemoteType
  url: string
  token?: string
  enabled: boolean
  description?: string
  metadataTTL?: number
  priority?: number
  syncInterval?: number
  syncPrefetch?: boolean
  mirror?: APTMirror | null
}

export const remoteAPI = {
  list: async (): Promise<ApiResponse<Remote[]>> => {
    const res = await request<{ items: Remote[] }>(`${API_BASE_URL}/remotes`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
  create: async (input: RemoteInput): Promise<ApiResponse<Remote>> =>
    request<Remote>(`${API_BASE_URL}/remotes`, { method: 'POST', body: JSON.stringify(input) }),
  update: async (name: string, input: Partial<RemoteInput>): Promise<ApiResponse<Remote>> =>
    request<Remote>(`${API_BASE_URL}/remotes/${name}`, { method: 'PUT', body: JSON.stringify(input) }),
  remove: async (name: string): Promise<ApiResponse> => request(`${API_BASE_URL}/remotes/${name}`, { method: 'DELETE' }),
  sync: async (name: string): Promise<ApiResponse<RemoteSyncReport>> => request(`${API_BASE_URL}/remotes/${name}/sync`, { method: 'POST' }),
  syncStatus: async (name: string): Promise<ApiResponse<RemoteSyncReport>> => request(`${API_BASE_URL}/remotes/${name}/sync`),
  purge: async (name: string): Promise<ApiResponse> => request(`${API_BASE_URL}/remotes/${name}/cache`, { method: 'DELETE' }),
  repositories: async (name: string): Promise<ApiResponse<Repository[]>> => {
    const res = await request<{ items: Repository[] }>(`${API_BASE_URL}/remotes/${name}/repositories`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
}

export interface AptPackage {
  distribution: string
  component: string
  architecture: string
  name: string
  version: string
  filename: string
  size: number
  sha256: string
  control: string
  uploadedAt: string
  uploadedBy?: string
}

export interface AptRepoSummary {
  name: string
  description?: string
  private: boolean
  packages: number
  bytes: number
  distributions: string[]
  components: string[]
  architectures: string[]
  createdAt: string
  updatedAt: string
}

export interface AptRepo extends Omit<AptRepoSummary, 'packages' | 'bytes' | 'distributions' | 'components' | 'architectures'> {
  packages: AptPackage[]
}

export const aptAPI = {
  list: async (): Promise<ApiResponse<{ items: AptRepoSummary[]; remotes: Remote[]; fingerprint: string }>> => request(`${API_BASE_URL}/apt/repos`),
  key: async (): Promise<ApiResponse<{ fingerprint: string; publicKey: string }>> => request(`${API_BASE_URL}/apt/key`),
  get: async (name: string): Promise<ApiResponse<AptRepo>> => request<AptRepo>(`${API_BASE_URL}/apt/repos/${name}`),
  create: async (input: { name: string; description?: string; private?: boolean }): Promise<ApiResponse<AptRepoSummary>> =>
    request(`${API_BASE_URL}/apt/repos`, { method: 'POST', body: JSON.stringify(input) }),
  update: async (name: string, input: { description?: string; private?: boolean }): Promise<ApiResponse<AptRepoSummary>> =>
    request(`${API_BASE_URL}/apt/repos/${name}`, { method: 'PUT', body: JSON.stringify(input) }),
  remove: async (name: string): Promise<ApiResponse> => request(`${API_BASE_URL}/apt/repos/${name}`, { method: 'DELETE' }),
  upload: async (name: string, file: File, distribution: string, component: string): Promise<ApiResponse<AptPackage>> => {
    const form = new FormData()
    form.append('file', file)
    form.append('distribution', distribution)
    form.append('component', component)
    return request<AptPackage>(`${API_BASE_URL}/apt/repos/${name}/packages`, { method: 'POST', body: form })
  },
  removePackage: async (name: string, p: AptPackage): Promise<ApiResponse> =>
    request(`${API_BASE_URL}/apt/repos/${name}/packages/${p.distribution}/${p.component}/${p.architecture}/${p.name}/${encodeURIComponent(p.version)}`, { method: 'DELETE' }),
}

export interface ApiToken {
  id: string
  name: string
  scopes: string[]
  createdAt: string
  lastUsedAt?: string
}

export const tokenAPI = {
  list: async (): Promise<ApiResponse<ApiToken[]>> => request<ApiToken[]>(`${API_BASE_URL}/tokens`),
  create: async (name: string, scopes: string[]): Promise<ApiResponse<ApiToken & { token: string }>> =>
    request(`${API_BASE_URL}/tokens`, { method: 'POST', body: JSON.stringify({ name, scopes }) }),
  revoke: async (id: string): Promise<ApiResponse> => request(`${API_BASE_URL}/tokens/${id}`, { method: 'DELETE' }),
}

export const brandingAPI = {
  uploadLogo: async (file: File): Promise<ApiResponse> =>
    request(`${API_BASE_URL}/branding/logo`, { method: 'PUT', headers: { 'Content-Type': file.type }, body: file }),
  removeLogo: async (): Promise<ApiResponse> => request(`${API_BASE_URL}/branding/logo`, { method: 'DELETE' }),
  uploadBackdrop: async (file: File): Promise<ApiResponse> =>
    request(`${API_BASE_URL}/branding/backdrop`, { method: 'PUT', headers: { 'Content-Type': file.type }, body: file }),
  removeBackdrop: async (): Promise<ApiResponse> => request(`${API_BASE_URL}/branding/backdrop`, { method: 'DELETE' }),
}

export interface GCReport {
  startedAt: string
  durationMs: number
  dryRun: boolean
  graceSeconds: number
  scannedBlobs: number
  scannedBytes: number
  referenced: number
  candidates: number
  candidateBytes: number
  skippedRecent: number
  removed: number
  bytesFreed: number
  errors?: string[]
}

export interface StorageInfo {
  backend: string
  blobs: { count: number; bytes: number }
  usageError?: string
  gc: { graceSeconds: number; intervalSeconds: number; last: GCReport | null }
}

export interface TrustedCertificate {
  subject: string
  issuer: string
  notBefore: string
  notAfter: string
  source: string
  isCA: boolean
}

export interface TrustStore {
  sources: string[]
  certificates: TrustedCertificate[]
  warnings?: string[]
  loadedAt: string
}

export const certificatesAPI = {
  get: async (): Promise<ApiResponse<TrustStore>> => request<TrustStore>(`${API_BASE_URL}/system/certificates`),
}

export const storageAPI = {
  info: async (): Promise<ApiResponse<StorageInfo>> => request<StorageInfo>(`${API_BASE_URL}/storage`),
  gc: async (dryRun: boolean, grace?: string): Promise<ApiResponse<GCReport>> => {
    const params = new URLSearchParams()
    if (dryRun) params.set('dryRun', 'true')
    if (grace) params.set('grace', grace)
    return request<GCReport>(`${API_BASE_URL}/storage/gc?${params.toString()}`, { method: 'POST' })
  },
}

export interface TransferDestination {
  name: string
  type: 'local' | 's3'
  description?: string
  path?: string
  endpoint?: string
  region?: string
  bucket?: string
  prefix?: string
  accessKey?: string
  secretSet?: boolean
  useSSL?: boolean
  pathStyle?: boolean
  splitBytes: number
  builtin?: boolean
  createdAt?: string
}

export interface TransferPart {
  name: string
  size: number
  sha256: string
}

export interface TransferBundle {
  id: string
  sequence: number
  mode: string
  baselineId?: string
  label?: string
  destination: string
  createdAt: string
  parts: TransferPart[]
  blobs: number
  blobBytes: number
  repositories: number
  aptRepos: number
  remoteCaches: number
  sourceInstance: string
  profile?: string
  selection?: TransferSelection
  deltaKey?: string
}

/** Whole sources by name; ['*'] means every source of that kind. */
export interface TransferSelection {
  repositories: string[]
  remotes: string[]
  aptRepos: string[]
  /** Carry the vulnerability scanner databases. */
  databases?: boolean
}

export interface TransferSource {
  name: string
  type: string
  description?: string
  mirror?: boolean
  offline?: boolean
}

export interface TransferSources {
  repositories: TransferSource[]
  remotes: TransferSource[]
  aptRepos: TransferSource[]
}

export interface TransferProfile {
  name: string
  description?: string
  destination: string
  selection: TransferSelection
  splitBytes: number
  createdAt?: string
  updatedAt?: string
  exports?: number
  lastExport?: TransferBundle
}

export interface TransferAvailable {
  id: string
  sequence: number
  mode: string
  baselineId?: string
  label?: string
  createdAt: string
  sourceInstance: string
  referenced: number
  referencedBytes: number
  parts?: TransferPart[]
  imported: boolean
  profile?: string
  selection?: TransferSelection
  sources?: TransferSelection
}

export interface TransferImportReport {
  bundleId: string
  sequence: number
  blobs: number
  blobBytes: number
  repositories: number
  remoteCaches: number
  aptRepos: number
  missing: number
  missingSample?: string[]
  warnings?: string[]
  createdRemotes?: string[]
  pruned?: number
}

export interface TransferJob {
  id: string
  kind: 'export' | 'import'
  status: 'running' | 'done' | 'failed'
  startedAt: string
  finishedAt?: string
  phase: string
  done: number
  total: number
  bytes: number
  parts: number
  error?: string
  bundle?: TransferBundle
  import?: TransferImportReport
  params?: Record<string, unknown>
}

export interface TransferImportRecord {
  bundleId: string
  sequence: number
  source: string
  importedAt: string
  blobs: number
  repositories: number
  missing: number
}

export const transferAPI = {
  overview: async (): Promise<ApiResponse<{ instanceId: string; defaultSplitBytes: number; exports: number; imports: number; lastJob?: TransferJob }>> =>
    request(`${API_BASE_URL}/transfer`),
  destinations: async (): Promise<ApiResponse<TransferDestination[]>> => {
    const res = await request<{ items: TransferDestination[] }>(`${API_BASE_URL}/transfer/destinations`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
  createDestination: async (d: Partial<TransferDestination> & { secretKey?: string }): Promise<ApiResponse<TransferDestination>> =>
    request(`${API_BASE_URL}/transfer/destinations`, { method: 'POST', body: JSON.stringify(d) }),
  updateDestination: async (name: string, d: Partial<TransferDestination> & { secretKey?: string }): Promise<ApiResponse<TransferDestination>> =>
    request(`${API_BASE_URL}/transfer/destinations/${name}`, { method: 'PUT', body: JSON.stringify(d) }),
  deleteDestination: async (name: string): Promise<ApiResponse> => request(`${API_BASE_URL}/transfer/destinations/${name}`, { method: 'DELETE' }),
  testDestination: async (name: string): Promise<ApiResponse<{ ok: boolean; location: string; files: number; bundles: number }>> =>
    request(`${API_BASE_URL}/transfer/destinations/${name}/test`, { method: 'POST' }),
  exports: async (): Promise<ApiResponse<TransferBundle[]>> => {
    const res = await request<{ items: TransferBundle[] }>(`${API_BASE_URL}/transfer/exports`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
  startExport: async (body: { destination: string; mode?: string; splitBytes?: number; label?: string; selection?: TransferSelection }): Promise<ApiResponse<TransferJob>> =>
    request(`${API_BASE_URL}/transfer/exports`, { method: 'POST', body: JSON.stringify(body) }),
  resetDelta: async (chain?: string): Promise<ApiResponse> =>
    request(`${API_BASE_URL}/transfer/exports/reset${chain ? `?chain=${encodeURIComponent(chain)}` : ''}`, { method: 'POST' }),
  sources: async (): Promise<ApiResponse<TransferSources>> => request(`${API_BASE_URL}/transfer/sources`),
  profiles: async (): Promise<ApiResponse<TransferProfile[]>> => {
    const res = await request<{ items: TransferProfile[] }>(`${API_BASE_URL}/transfer/profiles`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
  createProfile: async (p: TransferProfile): Promise<ApiResponse<TransferProfile>> =>
    request(`${API_BASE_URL}/transfer/profiles`, { method: 'POST', body: JSON.stringify(p) }),
  updateProfile: async (name: string, p: TransferProfile): Promise<ApiResponse<TransferProfile>> =>
    request(`${API_BASE_URL}/transfer/profiles/${encodeURIComponent(name)}`, { method: 'PUT', body: JSON.stringify(p) }),
  deleteProfile: async (name: string): Promise<ApiResponse> => request(`${API_BASE_URL}/transfer/profiles/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  exportProfile: async (name: string, body: { mode?: string; label?: string }): Promise<ApiResponse<TransferJob>> =>
    request(`${API_BASE_URL}/transfer/profiles/${encodeURIComponent(name)}/export`, { method: 'POST', body: JSON.stringify(body) }),
  resetProfile: async (name: string): Promise<ApiResponse> => request(`${API_BASE_URL}/transfer/profiles/${encodeURIComponent(name)}/reset`, { method: 'POST' }),
  bundles: async (source: { destination?: string; path?: string }): Promise<ApiResponse<TransferAvailable[]>> => {
    const params = new URLSearchParams()
    if (source.destination) params.set('destination', source.destination)
    if (source.path) params.set('path', source.path)
    const res = await request<{ items: TransferAvailable[] }>(`${API_BASE_URL}/transfer/bundles?${params.toString()}`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
  imports: async (): Promise<ApiResponse<TransferImportRecord[]>> => {
    const res = await request<{ items: TransferImportRecord[] }>(`${API_BASE_URL}/transfer/imports`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
  startImport: async (body: { destination?: string; path?: string; bundleId?: string; force?: boolean }): Promise<ApiResponse<TransferJob>> =>
    request(`${API_BASE_URL}/transfer/imports`, { method: 'POST', body: JSON.stringify(body) }),
  jobs: async (): Promise<ApiResponse<TransferJob[]>> => {
    const res = await request<{ items: TransferJob[] }>(`${API_BASE_URL}/transfer/jobs`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
  job: async (id: string, wait = false): Promise<ApiResponse<TransferJob>> => request(`${API_BASE_URL}/transfer/jobs/${id}${wait ? '?wait=true' : ''}`),
}

export interface VulnPolicy {
  enabled: boolean
  mode: 'enforce' | 'report'
  severities: string[]
  scanners: string[]
  ignoreUnfixed: boolean
  failOpen: boolean
  allowIds: string[]
  allowPackages: string[]
  exemptRemotes: string[]
  ensureFixes: boolean
  contentScan: boolean
  maxContentBytes: number
  dbUpdateHours: number
  updatedAt?: string
  updatedBy?: string
}

export interface VulnScanner {
  name: string
  path?: string
  available: boolean
  version?: string
  dbBuilt?: string
  dbReady: boolean
  error?: string
}

export interface VulnScannerStatus {
  scanners: VulnScanner[]
  ready: boolean
  problem?: string
  lastUpdate?: string
  lastUpdateOk: boolean
  updateError?: string
  updating: boolean
}

export interface VulnRun {
  running: boolean
  phase?: string
  startedAt?: string
  finishedAt?: string
  trigger?: string
  remotes: number
  purged: number
  error?: string
}

export interface VulnRemoteSummary {
  name: string
  type: string
  mirror?: boolean
  offline?: boolean
  gated: boolean
  reviewed: boolean
  coverage: 'advisories' | 'content' | 'none' | 'pending'
  inventories: number
  packages: number
  blocked: number
  fixAvailable: number
  fixMissing: number
  unfixed: number
  unscanned: number
  purged: number
  lastReview?: string
  note?: string
}

export interface VulnFinding {
  id: string
  aliases?: string[]
  severity: string
  fixedVersion?: string
  fixState?: string
  scanners: string[]
  component?: string
}

export interface VulnFix {
  version?: string
  available: boolean
  remote?: string
  path?: string
  offered?: string
  held?: boolean
  note?: string
  checkedAt?: string
}

export interface VulnBlocked {
  remote: string
  type: string
  name: string
  version: string
  arch?: string
  distro?: string
  path?: string
  findings: VulnFinding[]
  total: number
  fix?: VulnFix
}

export interface VulnEvent {
  time: string
  action: string
  remote: string
  type: string
  package: string
  version?: string
  path?: string
  reason?: string
  fix?: string
  reported?: boolean
}

export interface VulnOverview {
  policy: VulnPolicy
  scanners: VulnScannerStatus
  run: VulnRun
  remotes: VulnRemoteSummary[]
}

export const vulnAPI = {
  overview: async (): Promise<ApiResponse<VulnOverview>> => request(`${API_BASE_URL}/vulnerabilities`),
  savePolicy: async (p: VulnPolicy): Promise<ApiResponse<VulnPolicy>> => request(`${API_BASE_URL}/vulnerabilities/policy`, { method: 'PUT', body: JSON.stringify(p) }),
  updateDatabases: async (): Promise<ApiResponse> => request(`${API_BASE_URL}/vulnerabilities/databases/update`, { method: 'POST' }),
  rescan: async (): Promise<ApiResponse> => request(`${API_BASE_URL}/vulnerabilities/rescan`, { method: 'POST' }),
  blocked: async (remote: string, limit = 200, q = ''): Promise<ApiResponse<{ items: VulnBlocked[]; total: number }>> =>
    request(`${API_BASE_URL}/vulnerabilities/remotes/${encodeURIComponent(remote)}/blocked?limit=${limit}&q=${encodeURIComponent(q)}`),
  events: async (limit = 50): Promise<ApiResponse<VulnEvent[]>> => {
    const res = await request<{ items: VulnEvent[] }>(`${API_BASE_URL}/vulnerabilities/events?limit=${limit}`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
}

export interface OidcStatus {
  enabled: boolean
  provider: string
  displayName: string
  allowPasswordLogin: boolean
  loginUrl: string
}

export interface OidcConfig {
  enabled: boolean
  provider: 'keycloak' | 'authentik' | 'generic'
  displayName: string
  label?: string
  issuerUrl: string
  clientId: string
  clientSecret?: string
  clientSecretSet?: boolean
  scopes: string
  uiUrl: string
  usernameClaim: string
  emailClaim: string
  groupsClaim: string
  adminGroups: string[]
  defaultGroups: string[]
  syncGroups: boolean
  autoCreateUsers: boolean
  allowPasswordLogin: boolean
  insecureSkipVerify: boolean
  redirectUri?: string
  updatedAt?: string
}

export interface OidcTestResult {
  ok: boolean
  error?: string
  discoveryUrl?: string
  issuer?: string
  authorizationEndpoint?: string
  tokenEndpoint?: string
  userinfoEndpoint?: string
  jwksUri?: string
  scopesSupported?: string[]
  redirectUri?: string
  warnings?: string[]
}

export const oidcAPI = {
  /** Public: what the login page needs. */
  status: async (): Promise<ApiResponse<OidcStatus>> => request(`${API_BASE_URL}/auth/oidc`),
  /** Where to send the browser to start single sign-on. */
  loginUrl: (returnTo: string): string => `${API_BASE_URL}/auth/oidc/login?return_to=${encodeURIComponent(returnTo)}`,
  get: async (): Promise<ApiResponse<OidcConfig>> => request(`${API_BASE_URL}/oidc`),
  update: async (cfg: Partial<OidcConfig>): Promise<ApiResponse<OidcConfig>> => request(`${API_BASE_URL}/oidc`, { method: 'PUT', body: JSON.stringify(cfg) }),
  test: async (cfg: Partial<OidcConfig>): Promise<ApiResponse<OidcTestResult>> => request(`${API_BASE_URL}/oidc/test`, { method: 'POST', body: JSON.stringify(cfg) }),
}

export type DependencyKind = 'hub' | 'url' | 'pip'

export interface Dependency {
  kind: DependencyKind
  repo?: string
  repoType?: 'model' | 'dataset' | 'space'
  remote?: string
  url?: string
  collection?: string
  path?: string
  package?: string
  version?: string
  index?: string
  note?: string
}

export interface DependencyStatus {
  key: string
  kind: DependencyKind
  state: 'cached' | 'partial' | 'missing' | 'error'
  files: number
  cached: number
  bytes: number
  error?: string
  checkedAt?: string
  detail?: Record<string, string>
}

export interface DependencyPreset {
  id: string
  name: string
  description: string
  matchesModelTypes: string[]
  dependencies: Dependency[]
}

export interface Job {
  id: string
  kind: 'import' | 'dependencies'
  target: string
  label: string
  status: 'running' | 'done' | 'failed'
  startedAt: string
  finishedAt?: string
  phase?: string
  done: number
  total: number
  bytes: number
  error?: string
  errors?: string[]
  result?: Record<string, unknown>
}

export interface DependenciesResponse {
  dependencies: Dependency[]
  status: { repository: string; items: DependencyStatus[]; checkedAt?: string; fetchedAt?: string }
  suggestions: DependencyPreset[]
  job?: Job
}

export const dependencyAPI = {
  get: async (namespace: string, name: string, type?: RepoType): Promise<ApiResponse<DependenciesResponse>> =>
    request(`${API_BASE_URL}/repositories/${namespace}/${name}/dependencies${type ? `?type=${type}` : ''}`),
  set: async (namespace: string, name: string, body: { dependencies?: Dependency[]; preset?: string }, type?: RepoType): Promise<ApiResponse<DependenciesResponse>> =>
    request(`${API_BASE_URL}/repositories/${namespace}/${name}/dependencies${type ? `?type=${type}` : ''}`, { method: 'PUT', body: JSON.stringify(body) }),
  fetch: async (namespace: string, name: string, type?: RepoType): Promise<ApiResponse<Job>> =>
    request(`${API_BASE_URL}/repositories/${namespace}/${name}/dependencies/fetch${type ? `?type=${type}` : ''}`, { method: 'POST' }),
  presets: async (): Promise<ApiResponse<DependencyPreset[]>> => {
    const res = await request<{ items: DependencyPreset[] }>(`${API_BASE_URL}/dependencies/presets`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
}

export const jobAPI = {
  get: async (id: string, wait = false): Promise<ApiResponse<Job>> => request(`${API_BASE_URL}/jobs/${id}${wait ? '?wait=true' : ''}`),
  cancel: async (id: string): Promise<ApiResponse> => request(`${API_BASE_URL}/jobs/${id}`, { method: 'DELETE' }),
  list: async (kind?: string, target?: string): Promise<ApiResponse<Job[]>> => {
    const params = new URLSearchParams()
    if (kind) params.set('kind', kind)
    if (target) params.set('target', target)
    const res = await request<{ items: Job[] }>(`${API_BASE_URL}/jobs?${params.toString()}`)
    return res.data ? { data: res.data.items || [], status: res.status } : { error: res.error, status: res.status }
  },
}

export const importAPI = {
  start: async (body: { source: string; repoType?: RepoType; remote?: string; targetNamespace?: string; targetName?: string; private?: boolean; overwrite?: boolean; include?: string[]; exclude?: string[] }): Promise<ApiResponse<Job>> =>
    request(`${API_BASE_URL}/repositories/import`, { method: 'POST', body: JSON.stringify(body) }),
}

export const healthAPI = {
  check: async (): Promise<ApiResponse<{ status: string; version: string; blobs?: string }>> => request(`${BACKEND_URL}/health`),
}
