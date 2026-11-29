// API fixtures for the visual baseline (visual/pages.pw.js).
//
// Shapes were captured from a real backend (a rule-engine-only run of the
// "Payments Gateway" model, then trimmed): ids are short and readable and
// every timestamp is fixed, so nothing here depends on when the test runs.
// When a page starts calling a new endpoint, the test fails listing it; run
// it once in proxy mode (see TESTING.md) to see the real response, then add
// a route below.

export const FIXED_NOW = new Date('2026-11-29T12:00:00Z')
export const MODEL_ID = 'm-payments'

const PROJECT_ID = '00000000-0000-0000-0000-000000000000'
const CREATED = '2026-11-27T09:30:00+00:00'
const UPDATED = '2026-11-28T14:05:00+00:00'

const USER = {
  id: 'u-admin', username: 'admin', email: 'admin@paranoid.local', display_name: 'Administrator',
  is_active: 1, is_admin: 1, created_at: CREATED, updated_at: CREATED, last_login_at: null,
}

const PROJECT = {
  id: PROJECT_ID, name: 'Default Project', description: 'Automatically created on first startup',
  default_provider: null, default_model: null, default_iterations: null, default_temperature: null,
  is_archived: 0, created_by: null, created_at: CREATED, updated_at: UPDATED,
  staleness_threshold_days: 30, last_activity_at: UPDATED,
}

const CONFIG = {
  version: '1.6.3', default_provider: 'anthropic', provider: 'anthropic', model: 'claude-sonnet-5-5',
  fast_model: 'claude-haiku-4-5-20251001', fast_model_openai: 'gpt-4.1-mini', fast_model_bedrock: '',
  fast_model_ollama: '', default_iterations: 3, max_iteration_count: 15, min_iteration_count: 1,
  ollama_base_url: 'http://host.docker.internal:11434', aws_region: '', aws_profile: '', log_level: 'info',
  similarity_threshold: 0.85, dedup_saturation_threshold: 0.7, min_iterations: 1,
  deps_analysis_enabled: true, registration: 'open', anthropic_api_key_set: true,
  anthropic_api_key_source: 'stored', openai_api_key_set: false, openai_api_key_source: null,
  first_run: false, config_secret_required: true,
}

const HEALTH = { status: 'healthy', version: '1.6.3', provider: 'anthropic', model: 'claude-sonnet-5-5' }

const DESCRIPTION = 'A payments API gateway built with FastAPI. Public clients authenticate with OAuth2 bearer ' +
  'tokens issued by Keycloak. The gateway forwards requests to an order service and a billing service over ' +
  'internal HTTP. Orders are stored in PostgreSQL; card tokens are kept in AWS S3 with server-side ' +
  'encryption. An admin dashboard (React) lets support staff refund orders. Redis caches sessions.'

// [name, STRIDE category, target, impact, likelihood, DREAD (D,R,E,A,D), status, description, mitigations, ATT&CK]
const THREAT_ROWS = [
  ['AWS IAM Root Account Active Access Keys', 'Spoofing', 'AWS IAM Root Account', 'Critical', 'Medium',
    [9, 7, 5, 6, 5], 'pending',
    'The root user has active programmatic access keys that bypass every IAM policy boundary. Whoever ' +
    'obtains them can disable logging, delete resources and lock legitimate administrators out.',
    ['Delete all root user access keys', 'Enable hardware MFA on root and keep it for break-glass use only'],
    [['T1078.001', 'Default Accounts']]],
  ['AWS Lambda Function Assigned Administrator IAM Role', 'Elevation of Privilege', 'AWS Lambda Function',
    'Critical', 'Medium', [7, 6, 5, 8, 5], 'approved',
    'A Lambda execution role grants AdministratorAccess. Code execution inside the function through ' +
    'injection or a vulnerable dependency inherits full account access.',
    ['Scope execution roles to the exact resources the function uses', 'Generate least-privilege policies with IAM Access Analyzer'],
    [['T1651', 'Cloud Administration Command'], ['T1098.003', 'Additional Cloud Roles']]],
  ['S3 Public Bucket Misconfiguration', 'Information Disclosure', 'Card Token Bucket (S3)', 'Critical',
    'Medium', [6, 5, 4, 6, 6], 'approved',
    'A misconfigured Block Public Access setting or ACL lets any internet user list and download the ' +
    'card-token bucket.',
    ['Enable S3 Block Public Access at the account level', 'Audit bucket policies with AWS Config'],
    [['T1530', 'Data from Cloud Storage']]],
  ['AWS S3 Bucket Server Access Logging Disabled', 'Repudiation', 'Card Token Bucket (S3)', 'Low', 'High',
    [7, 5, 7, 8, 3], 'pending',
    'Without server access logs there is no record of who read which object, so unauthorised access ' +
    'cannot be detected or reconstructed.',
    ['Send server access logs to a central, access-controlled bucket'],
    [['T1685.002', 'Disable or Modify Cloud Log']]],
  ['AWS S3 Bucket MFA Delete Not Enabled', 'Tampering', 'Card Token Bucket (S3)', 'Medium', 'Low',
    [6, 4, 6, 6, 4], 'pending',
    'Versioning is on but MFA Delete is not, so stolen API keys are enough to destroy every object ' +
    'version with no recovery path.',
    ['Enable MFA Delete on buckets holding irreplaceable data', 'Combine it with S3 Object Lock'],
    [['T1556.006', 'Multi-Factor Authentication']]],
  ['Redis Persistence Without Encryption at Rest', 'Information Disclosure', 'Redis Session Cache', 'High',
    'Low', [4, 8, 6, 8, 4], 'rejected',
    'RDB and AOF files are written to disk in plaintext, exposing cached session tokens if the disk or a ' +
    'backup is compromised.',
    ['Enable full-disk encryption on Redis data volumes'],
    [['T1680', 'Local Storage Discovery']]],
]

const THREATS = THREAT_ROWS.map(([name, stride, target, impact, likelihood, dread, status, description, mitigations, attack], i) => ({
  id: `t-${i + 1}`,
  model_id: MODEL_ID,
  stride_category: stride,
  maestro_category: null,
  name,
  description,
  target,
  impact,
  likelihood,
  dread_damage: dread[0],
  dread_reproducibility: dread[1],
  dread_exploitability: dread[2],
  dread_affected_users: dread[3],
  dread_discoverability: dread[4],
  dread_score: Math.round((dread.reduce((a, b) => a + b, 0) / 5) * 10) / 10,
  mitigations,
  status,
  iteration_number: 1,
  created_at: CREATED,
  updated_at: UPDATED,
  source: i % 2 ? 'rule_engine' : 'llm',
  confidence: 0.85,
  dependency_ref: null,
  attack_techniques: attack.map(([id, techniqueName]) => ({
    id, name: techniqueName, url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}`,
    confidence: 0.5, method: 'embedding',
  })),
  cvss_vector: null,
  cvss_score: null,
  cvss_severity: null,
  target_asset_id: null,
}))

const ASSET_ROWS = [
  ['a-gateway', 'Asset', 'API Gateway'],
  ['a-orders', 'Asset', 'Order Service'],
  ['a-db', 'Asset', 'PostgreSQL Orders DB'],
  ['a-bucket', 'Asset', 'Card Token Bucket (S3)'],
  ['a-client', 'Entity', 'Public Client'],
  ['a-staff', 'Entity', 'Support Staff'],
]
const ASSETS = ASSET_ROWS.map(([id, type, name]) => ({
  id, model_id: MODEL_ID, type, name, description: `${name} of the payments system`,
  user_edited: 1, created_at: CREATED, maestro_categories: [], generated_key: null,
}))
const assetId = (name) => ASSET_ROWS.find(([, , n]) => n === name)[0]

const FLOWS = [
  ['f-1', 'Public Client', 'API Gateway', 'OAuth2 bearer requests'],
  ['f-2', 'API Gateway', 'Order Service', 'Internal HTTP order calls'],
  ['f-3', 'Order Service', 'PostgreSQL Orders DB', 'Order reads and writes'],
].map(([id, source, target, text]) => ({
  id, model_id: MODEL_ID, flow_type: 'data', flow_description: text, source_entity: source,
  target_entity: target, user_edited: 1, created_at: CREATED, source_asset_id: assetId(source),
  target_asset_id: assetId(target), generated_key: null,
}))

const BOUNDARIES = [{
  id: 'b-1', model_id: MODEL_ID, purpose: 'Internet to DMZ', source_entity: 'Public Client',
  target_entity: 'API Gateway', user_edited: 1, created_at: CREATED, source_asset_id: 'a-client',
  target_asset_id: 'a-gateway', generated_key: null,
}]

const USAGE = {
  steps: [], by_model: [], total_tokens: 0, fast_model: null, fast_model_tokens: 0, fast_model_share: null,
  fast_routing_disabled: false, refusal_count: 0, effort: null, stopped_reason: 'provider_offline',
  coverage_guard: null,
}

const MODEL_BASE = {
  id: MODEL_ID, title: 'Payments Gateway', description: DESCRIPTION, framework: 'STRIDE',
  provider: 'anthropic', model: 'claude-sonnet-5-5', status: 'completed', iteration_count: 1,
  created_at: CREATED, updated_at: UPDATED, code_source_id: null, created_by: null, gap_summaries: [],
  code_summary: null, assumptions: '["Internal network is not trusted"]', project_id: PROJECT_ID,
  usage_summary: JSON.stringify(USAGE), scoring_method: 'dread', has_ai_components: 0,
  stale_notified_at: null,
}

const MODEL_DETAIL = { ...MODEL_BASE, threats: THREATS, usage: USAGE, active_run: null, last_run_failure: null }

const listRow = (overrides) => ({ ...MODEL_BASE, threat_count: THREATS.length, ...overrides })
const MODEL_LIST = [
  listRow({}),
  listRow({
    id: 'm-chatbot', title: 'Support Chatbot', framework: 'MAESTRO', status: 'pending', iteration_count: 2,
    description: 'A customer support chatbot with retrieval over help articles and an order-lookup tool.',
    assumptions: null, threat_count: 0,
  }),
  listRow({ id: 'm-ledger', title: 'Ledger Service', framework: 'HYBRID', status: 'in_review', threat_count: 14 }),
  listRow({ id: 'm-mobile', title: 'Mobile Banking App', status: 'failed', threat_count: 0 }),
]

const MAESTRO_COVERAGE = {
  assessed: false,
  categories: ['Model Security', 'Data Security', 'LLM Security', 'Privacy', 'Supply Chain', 'Resource Abuse',
    'Pipeline Security', 'Reinforcement Learning', 'Distributed ML', 'Monitoring', 'Interpretability',
    'AutoML', 'Fairness'].map((category) => ({ category, status: 'not_assessed', threats: 0 })),
}

// Two run versions (A5's picker and "What changed" card): v2 is the latest run,
// one threat added and one rescored since v1.
const VERSIONS = [
  { id: 'v-2', model_id: MODEL_ID, number: 2, kind: 'run', run_id: 'r-2', threat_count: THREATS.length, created_by: 'u-admin', created_at: UPDATED },
  { id: 'v-1', model_id: MODEL_ID, number: 1, kind: 'run', run_id: 'r-1', threat_count: THREATS.length - 1, created_by: 'u-admin', created_at: CREATED },
]

const VERSION_DIFF = {
  model_id: MODEL_ID,
  base_version: 1,
  head_version: 2,
  summary: { base_count: THREATS.length - 1, head_count: THREATS.length, added: 1, removed: 0, changed: 1, unchanged: THREATS.length - 2 },
  threats: THREATS.map((t, i) => {
    if (i === THREATS.length - 1) return { status: 'added', head: t, base: null }
    if (i === 0) return { status: 'changed', head: t, base: { ...t, dread_score: t.dread_score - 1 } }
    return { status: 'unchanged', head: t, base: t }
  }),
  context: {
    assets: { added: [], removed: [], renamed: [], changed: [], unchanged: ASSETS.length },
    flows: { added: [FLOWS[2]], removed: [], renamed: [], changed: [], unchanged: FLOWS.length - 1 },
    trust_boundaries: { added: [], removed: [], renamed: [], changed: [], unchanged: BOUNDARIES.length },
  },
}

const model = (suffix) => new RegExp(`^/api/models/${MODEL_ID}${suffix}$`)

// [method, exact path or RegExp, body]
const ROUTES = [
  ['GET', '/health', HEALTH],
  ['GET', '/api/auth/me', USER],
  ['GET', /^\/api\/config\/?$/, CONFIG],
  ['GET', '/api/notifications', []],
  ['GET', /^\/api\/projects\/?$/, [PROJECT]],
  ['GET', /^\/api\/models\/?$/, MODEL_LIST],
  ['GET', model(''), MODEL_DETAIL],
  ['GET', model('/active-run'), { active_run: null }],
  ['GET', model('/threats'), THREATS],
  ['GET', model('/assets'), ASSETS],
  ['GET', model('/flows'), FLOWS],
  ['GET', model('/trust-boundaries'), BOUNDARIES],
  ['GET', model('/assignees'), []],
  ['GET', model('/comments/counts'), []],
  ['GET', model('/comments'), []],
  ['GET', model('/dependencies'), []],
  ['GET', model('/diagrams'), []],
  ['GET', model('/maestro-coverage'), MAESTRO_COVERAGE],
  ['GET', model('/versions'), VERSIONS],
  ['GET', model('/diff'), VERSION_DIFF],
]

/**
 * @param {string} method
 * @param {string} pathname
 * @returns {{ status?: number, body: unknown } | null}
 */
export function responseFor(method, pathname) {
  for (const [m, pattern, body] of ROUTES) {
    if (m !== method) continue
    if (typeof pattern === 'string' ? pattern === pathname : pattern.test(pathname)) return { body }
  }
  return null
}
