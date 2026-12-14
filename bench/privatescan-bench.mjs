#!/usr/bin/env node
// privatescan-bench.mjs: a reproducible benchmark of Taskdesk's private-scan (kit/lib/privatescan.mjs).
//
// It builds FAKE secrets at run time from vendor prefixes plus seeded random characters, so no real or
// realistic token is written in this file. Each one is put in a few contexts (plain line, .env line, JSON
// value, YAML, code string, markdown code block) and each checkout's scanner is asked whether it finds
// anything. A second set of harmless strings (hashes, UUIDs, placeholders, doc examples, IPv6 doc addresses)
// counts false alarms. Output: format names, contexts and caught/missed. Never the values.
//
//   node privatescan-bench.mjs [--seed=N] [--cli] <label>=<checkout> [<label>=<checkout> ...]
//
// <checkout> is a Taskdesk checkout (it has kit/lib/privatescan.mjs and .private-scan.json). In process the
// harness calls scanText(text, { config: loadConfig(checkout), deny: null }), which is what
// `node kit/lib/privatescan.mjs text` does inside the checkout without a private denylist (generic rules only).
// --cli also pipes every case through that real CLI and reports any case where its exit code disagrees.
// --seed changes the random characters (default 1); the tables should not change with it.
//
// Shape sources: gitleaks = a rule in gitleaks' default config (config/gitleaks.toml) has this shape;
// docs = the vendor's documented prefix, not cross-checked by gitleaks; issue = listed in Taskdesk issue #2765;
// taskdesk = the shape of a rule Taskdesk already has; unsure = from memory, details may differ.
import { execFileSync, spawnSync } from 'node:child_process'
import { createHmac } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const argv = process.argv.slice(2)
const opt = name => argv.find(a => a === `--${name}` || a.startsWith(`--${name}=`))
const SEED = Number(opt('seed')?.split('=')[1] ?? 1)
const USE_CLI = !!opt('cli')
const TARGETS = argv.filter(a => !a.startsWith('--')).map(a => {
  const i = a.indexOf('=')
  return i > 0 ? { label: a.slice(0, i), root: path.resolve(a.slice(i + 1)) } : { label: path.basename(a), root: path.resolve(a) }
})
if (!TARGETS.length) {
  console.error('usage: node privatescan-bench.mjs [--seed=N] [--cli] <label>=<taskdesk checkout> ...')
  process.exit(2)
}

// ---- seeded random ---------------------------------------------------------------------------------
let state = SEED | 0
const rand = () => {
  state = (state + 0x6d2b79f5) | 0
  let t = Math.imul(state ^ (state >>> 15), 1 | state)
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296
}
const UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
const LO = UP.toLowerCase()
const DIG = '0123456789'
const AL = {
  alnum: UP + LO + DIG, upnum: UP + DIG, lonum: LO + DIG, letters: UP + LO, lower: LO, digits: DIG,
  hex: DIG + 'abcdef', b32: UP + '234567', b64: UP + LO + DIG + '+/', b64url: UP + LO + DIG + '-_',
  bech32: 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.toUpperCase(),
}
const r = (alpha, n) => Array.from({ length: n }, () => AL[alpha][Math.floor(rand() * AL[alpha].length)]).join('')
const num = n => String(1 + Math.floor(rand() * 9)) + r('digits', n - 1) // no leading zero
const bytes = n => Buffer.from(Array.from({ length: n }, () => Math.floor(rand() * 256)))
const b64 = buf => buf.toString('base64')
const b64url = x => Buffer.from(x).toString('base64url')
const j = (...p) => p.join('')
const uuid = () => { const h = r('hex', 32); return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20)}` }
const h4 = () => r('hex', 4).replace(/^0+(?=.)/, '')
const pw = () => r('alnum', 24)

// ---- key material: real ASN.1 header bytes of each key type, then random bytes ----------------------
const wrap = (s, n = 64) => s.match(new RegExp(`.{1,${n}}`, 'g')).join('\n')
const pemHead = (kind, end) => `-----${end ? 'END' : 'BEGIN'} ${kind ? kind + ' ' : ''}PRIV` + 'ATE KEY-----'
const pem = (kind, der) => [pemHead(kind), wrap(b64(der)), pemHead(kind, true)].join('\n')
const hex = s => Buffer.from(s, 'hex')
const DER = {
  rsa: () => Buffer.concat([hex('308204a40201000282010100'), bytes(1188)]), // PKCS#1, RSA-2048
  ec: () => Buffer.concat([hex('30770201010420'), bytes(32), hex('a00a06082a8648ce3d030107a14403420004'), bytes(64)]), // SEC1, P-256
  pkcs8: () => Buffer.concat([hex('308204bd020100300d06092a864886f70d0101010500048204a7308204a30201000282010100'), bytes(1180)]),
  enc: () => Buffer.concat([hex('308205'), bytes(1300)]),
}
const opensshBody = () => {
  const s = str => Buffer.concat([Buffer.from([0, 0, 0, str.length]), Buffer.from(str)])
  return Buffer.concat([Buffer.from('openssh-key-v1\0', 'latin1'), s('none'), s('none'), Buffer.from([0, 0, 0, 0, 0, 0, 0, 1]), bytes(330)])
}
const pgp = () => {
  const kind = ['PGP PRIV', 'ATE KEY BLOCK'].join('')
  return [`-----BEGIN ${kind}-----`, '', wrap(b64(Buffer.concat([hex('95039804'), bytes(600)]))), `=${r('b64', 4)}`, `-----END ${kind}-----`].join('\n')
}
const ppk = () => {
  const pub = Buffer.concat([hex('0000000b'), Buffer.from('ssh-ed25519'), hex('00000020'), bytes(32)])
  return [
    'PuTTY-User-Key-File-3: ssh-ed25519', 'Encryption: none', 'Comment: eddsa-key-20261214', 'Public-Lines: 2',
    wrap(b64(pub)), 'Private-Lines: 1', b64(Buffer.concat([hex('00000020'), bytes(32)])), `Private-MAC: ${r('hex', 64)}`,
  ].join('\n')
}
const jwt = (payload, key) => {
  const h = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))
  const p = b64url(JSON.stringify(payload))
  return `${h}.${p}.${createHmac('sha256', key).update(`${h}.${p}`).digest('base64url')}`
}
const T3 = b64url('OpenAI') // the marker OpenAI keys carry in the middle

// ---- contexts --------------------------------------------------------------------------------------
const CTX = { P: 'plain line', E: '.env line', J: 'JSON value', Y: 'YAML', C: 'code string', M: 'markdown code block' }
const camel = env => env.toLowerCase().replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase())
const indent = (s, pad) => s.split('\n').map(l => pad + l).join('\n')
const fence = (lang, body) => ['```' + lang, body, '```'].join('\n')
const RENDER = {
  P: (f, v) => v,
  E: (f, v) => `${f.env}=${v.includes('\n') ? JSON.stringify(v) : v}`,
  J: (f, v) => `{\n  "${f.keys?.json ?? camel(f.env)}": ${JSON.stringify(v)}\n}`,
  Y: (f, v) => (v.includes('\n') ? `${f.keys?.yaml ?? f.env.toLowerCase()}: |\n${indent(v, '  ')}` : `${f.keys?.yaml ?? f.env.toLowerCase()}: ${v}`),
  C: (f, v) => (v.includes('\n') ? `const ${camel(f.env)} = \`${v}\`` : `const client = createClient({ ${camel(f.env)}: '${v}' })`),
  M: (f, v) => {
    if (f.md) return fence('sh', f.md(v, f))
    if (f.kind === 'block') return fence('text', v)
    if (f.kind === 'url') return fence('sh', `docker run -e ${f.env}='${v}' app:latest`)
    if (f.kind === 'ctx') return fence('sh', `export ${f.env}=${v}`)
    return fence('sh', `curl -H "Authorization: Bearer ${v}" https://api.example.com/v1/me`)
  },
}

// ---- the secret formats ----------------------------------------------------------------------------
// kind: token (default) | url | block | ctx (no prefix: only meaningful next to a key name, so no plain line)
const F = []
const add = (id, name, group, src, env, make, o = {}) => F.push({ id, name, group, src, env, make, kind: 'token', ...o })

add('aws-key-id', 'AWS access key ID (AKIA)', 'cloud', 'gitleaks', 'AWS_ACCESS_KEY_ID', () => j('AK', 'IA', r('b32', 16)))
add('aws-temp-key-id', 'AWS temporary access key ID (ASIA)', 'cloud', 'gitleaks', 'AWS_ACCESS_KEY_ID', () => j('AS', 'IA', r('b32', 16)))
add('aws-secret-key', 'AWS secret access key (40 chars, no prefix)', 'cloud', 'docs', 'AWS_SECRET_ACCESS_KEY', () => r('b64', 40), { kind: 'ctx' })
add('gcp-sa-key', 'GCP service-account key JSON (private_key)', 'cloud', 'docs', 'GOOGLE_CREDENTIALS', () => ({
  type: 'service_account', project_id: `demo-${r('lonum', 6)}`, private_key_id: r('hex', 40), private_key: pem('', DER.pkcs8()) + '\n', client_id: num(21),
}), { kind: 'block', ctx: {
  P: (f, o) => JSON.stringify(o, null, 2),
  E: (f, o) => `GOOGLE_CREDENTIALS='${JSON.stringify(o)}'`,
  J: (f, o) => `{\n  "serviceAccount": ${JSON.stringify(o)}\n}`,
  Y: (f, o) => `stringData:\n  key.json: |\n${indent(JSON.stringify(o, null, 2), '    ')}`,
  C: (f, o) => `const credentials = { projectId: '${o.project_id}', privateKey: ${JSON.stringify(o.private_key)} }`,
  M: (f, o) => fence('json', JSON.stringify(o, null, 2)),
} })
add('google-api-key', 'Google API key (AIza)', 'cloud', 'gitleaks', 'GOOGLE_API_KEY', () => j('AI', 'za', r('b64url', 34), r('alnum', 1)))
add('google-api-key-dash', 'Google API key ending in "-" (edge case; may not occur in real keys)', 'cloud', 'gitleaks', 'GOOGLE_API_KEY', () => j('AI', 'za', r('b64url', 34), '-'))
add('google-oauth-secret', 'Google OAuth client secret (GOCSPX-)', 'cloud', 'issue', 'GOOGLE_CLIENT_SECRET', () => j('GOC', 'SPX-', r('b64url', 27), r('alnum', 1)))
add('azure-storage', 'Azure Storage connection string (AccountKey=)', 'cloud', 'docs', 'AZURE_STORAGE_CONNECTION_STRING',
  () => `DefaultEndpointsProtocol=https;AccountName=${r('lonum', 12)};AccountKey=${b64(bytes(64))};EndpointSuffix=core.windows.net`,
  { md: v => `az storage blob list -c logs --connection-string "${v}"` })
add('azure-ad-secret', 'Azure AD / Entra client secret (..Q~..)', 'cloud', 'gitleaks', 'AZURE_CLIENT_SECRET', () => j(r('alnum', 3), r('digits', 1), 'Q~', r('alnum', 34)))
add('digitalocean', 'DigitalOcean token (dop_v1_)', 'cloud', 'gitleaks', 'DIGITALOCEAN_TOKEN', () => j('dop', '_v1_', r('hex', 64)))
add('cloudflare', 'Cloudflare API token (40 chars, no prefix)', 'cloud', 'gitleaks', 'CLOUDFLARE_API_TOKEN', () => r('b64url', 39) + r('alnum', 1), { kind: 'ctx' })

add('openai-project', 'OpenAI project key (sk-proj-)', 'ai', 'gitleaks', 'OPENAI_API_KEY', () => j('sk-', 'proj-', r('b64url', 74), T3, r('b64url', 73), r('alnum', 1)))
add('openai-svcacct', 'OpenAI service-account key (sk-svcacct-)', 'ai', 'gitleaks', 'OPENAI_API_KEY', () => j('sk-', 'svcacct-', r('b64url', 74), T3, r('b64url', 73), r('alnum', 1)))
add('openai-legacy', 'OpenAI legacy key (sk- + 48 chars)', 'ai', 'gitleaks', 'OPENAI_API_KEY', () => j('sk-', r('alnum', 20), T3, r('alnum', 20)))
add('anthropic', 'Anthropic API key (sk-ant-api03-)', 'ai', 'gitleaks', 'ANTHROPIC_API_KEY', () => j('sk-', 'ant-api03-', r('b64url', 93), 'AA'))
add('openrouter', 'OpenRouter key (sk-or-v1-)', 'ai', 'taskdesk', 'OPENROUTER_API_KEY', () => j('sk-', 'or-v1-', r('hex', 64)))
add('huggingface', 'Hugging Face token (hf_)', 'ai', 'gitleaks', 'HF_TOKEN', () => j('hf', '_', r('letters', 34)))
add('replicate', 'Replicate token (r8_)', 'ai', 'docs', 'REPLICATE_API_TOKEN', () => j('r8', '_', r('alnum', 37)))
add('groq', 'Groq key (gsk_)', 'ai', 'docs', 'GROQ_API_KEY', () => j('gs', 'k_', r('alnum', 52)))
add('perplexity', 'Perplexity key (pplx-)', 'ai', 'gitleaks', 'PERPLEXITY_API_KEY', () => j('pp', 'lx-', r('alnum', 48)))
add('xai', 'xAI key (xai-)', 'ai', 'unsure', 'XAI_API_KEY', () => j('xa', 'i-', r('alnum', 80)))
add('cohere', 'Cohere key (40 chars, no prefix)', 'ai', 'gitleaks', 'COHERE_API_KEY', () => r('alnum', 40), { kind: 'ctx' })

add('github-classic', 'GitHub classic PAT (ghp_)', 'dev', 'gitleaks', 'GITHUB_TOKEN', () => j('gh', 'p_', r('alnum', 36)))
add('github-fine', 'GitHub fine-grained PAT (github_pat_)', 'dev', 'gitleaks', 'GITHUB_TOKEN', () => j('github', '_pat_', r('alnum', 22), '_', r('alnum', 59)))
add('github-app', 'GitHub App installation token (ghs_)', 'dev', 'gitleaks', 'GITHUB_TOKEN', () => j('gh', 's_', r('alnum', 36)))
add('gitlab-pat', 'GitLab PAT (glpat-)', 'dev', 'gitleaks', 'GITLAB_TOKEN', () => j('gl', 'pat-', r('b64url', 19), r('alnum', 1)))
add('gitlab-runner', 'GitLab runner token (glrt-)', 'dev', 'gitleaks', 'RUNNER_TOKEN', () => j('gl', 'rt-', r('b64url', 19), r('alnum', 1)))
add('npm', 'npm token (npm_)', 'dev', 'gitleaks', 'NPM_TOKEN', () => j('np', 'm_', r('alnum', 36)), { md: v => `//registry.npmjs.org/:_authToken=${v}` })
add('pypi', 'PyPI API token (pypi-)', 'dev', 'gitleaks', 'TWINE_PASSWORD', () => j('py', 'pi-', b64url(Buffer.concat([hex('020108'), Buffer.from('pypi.org'), hex('02'), bytes(120)]))))
add('dockerhub', 'Docker Hub PAT (dckr_pat_)', 'dev', 'docs', 'DOCKERHUB_TOKEN', () => j('dckr', '_pat_', r('b64url', 26), r('alnum', 1)),
  { md: v => `echo "${v}" | docker login -u ci-bot --password-stdin` })
add('slack-bot', 'Slack bot token (xoxb-)', 'dev', 'gitleaks', 'SLACK_BOT_TOKEN', () => j('xo', 'xb-', num(11), '-', num(13), '-', r('alnum', 24)))
add('slack-app', 'Slack app-level token (xapp-)', 'dev', 'gitleaks', 'SLACK_APP_TOKEN', () => j('xa', 'pp-1-A', r('upnum', 10), '-', num(13), '-', r('hex', 64)))
add('slack-webhook', 'Slack incoming webhook URL', 'dev', 'gitleaks', 'SLACK_WEBHOOK_URL',
  () => j('https://hooks.', 'slack.com/services/T', r('upnum', 8), '/B', r('upnum', 10), '/', r('alnum', 24)),
  { kind: 'url', md: v => `curl -X POST -d '{"text":"deploy done"}' ${v}` })
add('stripe-live', 'Stripe live secret key (sk_live_)', 'dev', 'gitleaks', 'STRIPE_SECRET_KEY', () => j('sk', '_live_', r('alnum', 99)))
add('stripe-restricted', 'Stripe restricted key (rk_live_)', 'dev', 'gitleaks', 'STRIPE_SECRET_KEY', () => j('rk', '_live_', r('alnum', 99)))
add('stripe-webhook', 'Stripe webhook signing secret (whsec_)', 'dev', 'docs', 'STRIPE_WEBHOOK_SECRET', () => j('wh', 'sec_', r('alnum', 32)))
add('twilio', 'Twilio auth token (32 hex, no prefix)', 'dev', 'docs', 'TWILIO_AUTH_TOKEN', () => r('hex', 32), { kind: 'ctx' })
add('sendgrid', 'SendGrid key (SG.)', 'dev', 'gitleaks', 'SENDGRID_API_KEY', () => j('S', 'G.', r('b64url', 22), '.', r('b64url', 42), r('alnum', 1)))
add('mailgun', 'Mailgun key (key-)', 'dev', 'gitleaks', 'MAILGUN_API_KEY', () => j('ke', 'y-', r('hex', 32)))
add('mailchimp', 'Mailchimp key (hex + -usNN)', 'dev', 'gitleaks', 'MAILCHIMP_API_KEY', () => j(r('hex', 32), '-us', num(2)))
add('shopify', 'Shopify admin token (shpat_)', 'dev', 'gitleaks', 'SHOPIFY_ACCESS_TOKEN', () => j('sh', 'pat_', r('hex', 32)))
add('discord-bot', 'Discord bot token (id.time.hmac)', 'dev', 'unsure', 'DISCORD_TOKEN',
  () => j(b64(Buffer.from(num(18))).replace(/=+$/, ''), '.', r('b64url', 6), '.', r('b64url', 37), r('alnum', 1)))
add('discord-webhook', 'Discord webhook URL', 'dev', 'docs', 'DISCORD_WEBHOOK_URL',
  () => j('https://discord.com/api/', 'webhooks/', num(19), '/', r('b64url', 67), r('alnum', 1)),
  { kind: 'url', md: v => `curl -H 'Content-Type: application/json' -d '{"content":"hi"}' ${v}` })
add('telegram', 'Telegram bot token (<id>:AA..)', 'dev', 'gitleaks', 'TELEGRAM_BOT_TOKEN', () => j(num(10), ':AA', r('b64url', 32), r('alnum', 1)))
add('atlassian', 'Atlassian API token (ATATT3)', 'dev', 'gitleaks', 'JIRA_API_TOKEN', () => j('ATA', 'TT3', r('b64url', 177), '=', r('hex', 8).toUpperCase()))
add('linear', 'Linear API key (lin_api_)', 'dev', 'gitleaks', 'LINEAR_API_KEY', () => j('lin', '_api_', r('alnum', 40)))
add('notion', 'Notion token (ntn_)', 'dev', 'gitleaks', 'NOTION_TOKEN', () => j('nt', 'n_', num(11), r('alnum', 35)))
add('notion-legacy', 'Notion legacy token (secret_)', 'dev', 'docs', 'NOTION_TOKEN', () => j('sec', 'ret_', r('alnum', 43)))
add('supabase-secret', 'Supabase secret key (sb_secret_)', 'dev', 'unsure', 'SUPABASE_SECRET_KEY', () => j('sb_', 'secret_', r('b64url', 30), r('alnum', 1)))
add('vercel', 'Vercel token (24 chars, no prefix)', 'dev', 'unsure', 'VERCEL_TOKEN', () => r('alnum', 24), { kind: 'ctx' })
add('netlify', 'Netlify token (no prefix)', 'dev', 'gitleaks', 'NETLIFY_AUTH_TOKEN', () => r('b64url', 42) + r('alnum', 1), { kind: 'ctx' })
add('doppler', 'Doppler personal token (dp.pt.)', 'dev', 'gitleaks', 'DOPPLER_TOKEN', () => j('dp', '.pt.', r('alnum', 43)))
add('vault', 'HashiCorp Vault token (hvs.)', 'dev', 'gitleaks', 'VAULT_TOKEN', () => j('hv', 's.', r('b64url', 94), r('alnum', 1)))
add('tailscale-auth', 'Tailscale auth key (tskey-auth-)', 'dev', 'issue', 'TS_AUTHKEY', () => j('tskey', '-auth-k', r('alnum', 11), 'CNTRL-', r('alnum', 33)))
add('tailscale-api', 'Tailscale API key (tskey-api-)', 'dev', 'docs', 'TAILSCALE_API_KEY', () => j('tskey', '-api-k', r('alnum', 11), 'CNTRL-', r('alnum', 33)))
add('sentry', 'Sentry user auth token (sntryu_)', 'dev', 'gitleaks', 'SENTRY_AUTH_TOKEN', () => j('sntr', 'yu_', r('hex', 64)))
add('grafana', 'Grafana service-account token (glsa_)', 'dev', 'gitleaks', 'GRAFANA_TOKEN', () => j('gl', 'sa_', r('alnum', 32), '_', r('hex', 8)))
add('newrelic', 'New Relic user key (NRAK-)', 'dev', 'gitleaks', 'NEW_RELIC_API_KEY', () => j('NR', 'AK-', r('upnum', 27)))
add('pulumi', 'Pulumi token (pul-)', 'dev', 'gitleaks', 'PULUMI_ACCESS_TOKEN', () => j('pu', 'l-', r('hex', 40)))
add('terraform', 'Terraform Cloud token (.atlasv1.)', 'dev', 'gitleaks', 'TFE_TOKEN', () => j(r('alnum', 14), '.atlas', 'v1.', r('b64url', 66), r('alnum', 1)))
add('mapbox-secret', 'Mapbox secret token (sk.eyJ..)', 'dev', 'docs', 'MAPBOX_SECRET_TOKEN',
  () => j('sk', '.', b64url(JSON.stringify({ u: r('lonum', 10), a: r('lonum', 25) })), '.', r('b64url', 21), r('alnum', 1)))
add('onepassword', '1Password service-account token (ops_)', 'dev', 'unsure', 'OP_SERVICE_ACCOUNT_TOKEN', () => j('op', 's_', b64(Buffer.from(JSON.stringify({
  signInAddress: 'my.1password.com', userAuth: { method: 'SRPg-4096', alg: 'PBES2g-HS256', iterations: 650000, salt: r('b64url', 22) },
  email: `${r('lonum', 13)}@1passwordserviceaccounts.com`, srpX: r('hex', 64),
  muk: { alg: 'A256GCM', ext: false, k: r('b64url', 43), key_ops: ['decrypt', 'encrypt'], kty: 'oct', kid: 'mp' },
  secretKey: j('A3-', r('upnum', 6), '-', r('upnum', 6), '-', r('upnum', 5), '-', r('upnum', 5), '-', r('upnum', 5), '-', r('upnum', 5)),
  throttleSecret: { seed: r('hex', 64), deviceUuid: r('lonum', 26) }, deviceUuid: r('lonum', 26),
}))).replace(/=+$/, '')))
add('age', 'age secret key (AGE-SECRET-KEY-1)', 'dev', 'gitleaks', 'SOPS_AGE_KEY', () => j('AGE-SECRET', '-KEY-1', r('bech32', 58)))

add('pem-rsa', 'PEM RSA private key', 'keys', 'gitleaks', 'PRIVATE_KEY', () => pem('RSA', DER.rsa()), { kind: 'block' })
add('pem-ec', 'PEM EC private key', 'keys', 'gitleaks', 'PRIVATE_KEY', () => pem('EC', DER.ec()), { kind: 'block' })
add('pem-pkcs8', 'PEM PKCS#8 private key', 'keys', 'gitleaks', 'PRIVATE_KEY', () => pem('', DER.pkcs8()), { kind: 'block' })
add('pem-encrypted', 'PEM encrypted private key', 'keys', 'gitleaks', 'PRIVATE_KEY', () => pem('ENCRYPTED', DER.enc()), { kind: 'block' })
add('openssh', 'OpenSSH private key', 'keys', 'gitleaks', 'SSH_PRIVATE_KEY', () => [pemHead('OPENSSH'), wrap(b64(opensshBody()), 70), pemHead('OPENSSH', true)].join('\n'), { kind: 'block' })
add('pgp', 'PGP private key block', 'keys', 'issue', 'GPG_PRIVATE_KEY', pgp, { kind: 'block' })
add('putty', 'PuTTY private key file (.ppk)', 'keys', 'docs', 'PPK_FILE', ppk, { kind: 'block' })
add('pkcs8-bare', 'PKCS#8 key body without PEM header (MIIEv..)', 'keys', 'docs', 'PRIVATE_KEY', () => b64(DER.pkcs8()), { md: v => `export PRIVATE_KEY=${v}` })
add('kube-key-data', 'kubeconfig client-key-data (base64 of a PEM key)', 'keys', 'docs', 'KUBE_CLIENT_KEY', () => b64(Buffer.from(pem('RSA', DER.rsa()) + '\n')), {
  keys: { yaml: '    client-key-data', json: 'client-key-data' },
  md: v => ['users:', '- name: admin', '  user:', `    client-key-data: ${v}`].join('\n'),
})
add('jwt', 'JWT (e.g. Supabase service_role key)', 'keys', 'gitleaks', 'SUPABASE_SERVICE_ROLE_KEY',
  () => jwt({ iss: 'supabase', ref: r('lower', 20), role: 'service_role', iat: 1765000000, exp: 2080000000 }, r('alnum', 40)))

add('postgres-cloud', 'Postgres URL with password, cloud host', 'urls', 'docs', 'DATABASE_URL',
  () => `postgresql://app_${r('lower', 5)}:${pw()}@ep-${r('lower', 6)}-${r('lower', 7)}-${num(6)}.us-east-2.aws.neon.tech/neondb?sslmode=require`, { kind: 'url' })
add('postgres-docker', 'Postgres URL with password, docker host (db:5432)', 'urls', 'docs', 'DATABASE_URL', () => `postgres://app:${pw()}@db:5432/app`, { kind: 'url' })
add('mysql-private', 'MySQL URL with password, private-IP host', 'urls', 'docs', 'DATABASE_URL', () => `mysql://root:${pw()}@10.${num(1)}.${num(1)}.${num(2)}:3306/shop`, { kind: 'url' })
add('mongodb-srv', 'MongoDB+srv URL with password', 'urls', 'docs', 'MONGODB_URI', () => `mongodb+srv://admin:${pw()}@cluster0.${r('lonum', 5)}.mongodb.net/?retryWrites=true&w=majority`, { kind: 'url' })
add('redis-cloud', 'Redis URL with password, cloud host', 'urls', 'docs', 'REDIS_URL', () => `rediss://default:${pw()}@${r('lower', 6)}-${r('lower', 6)}-${num(5)}.upstash.io:6379`, { kind: 'url' })
add('https-basic', 'HTTPS URL with user:password (basic auth)', 'urls', 'docs', 'NPM_REGISTRY_URL', () => `https://ci-bot:${pw()}@nexus.${r('lower', 8)}.io/repository/npm-private/`, { kind: 'url' })

add('generic-secret', 'Generic SESSION_SECRET=<32 chars>', 'generic', '-', 'SESSION_SECRET', () => r('alnum', 32), { kind: 'ctx' })
add('generic-password', 'Generic SMTP_PASSWORD=<20 chars>', 'generic', '-', 'SMTP_PASSWORD', () => r('alnum', 20), { kind: 'ctx' })
add('generic-hex-key', 'Generic PAYMENTS_API_KEY=<32 hex>', 'generic', '-', 'PAYMENTS_API_KEY', () => r('hex', 32), { kind: 'ctx' })

add('tailscale-ipv6', 'Tailscale IPv6 node address (fd7a:115c:a1e0::/48)', 'infra', 'docs', 'NODE_IP6',
  () => ['fd7a', '115c', 'a1e0', h4(), h4(), h4(), h4(), h4()].join(':'), { md: v => `ping6 ${v}` })
add('public-ipv6', 'Public IPv6 address (global unicast)', 'infra', 'docs', 'SERVER_IP6',
  () => ['2a01', '4f8', h4(), h4(), h4(), h4(), h4(), h4()].join(':'), { md: v => `curl -g "http://[${v}]:8080/health"` })

// ---- harmless strings (false-alarm set) ------------------------------------------------------------
const B = []
const ok = (id, name, text, note = '') => B.push({ id, name, text, note })
const PNG_SIG = hex('89504e470d0a1a0a0000000d49484452')
ok('uuid', 'UUID v4 in JSON', `"requestId": "${uuid()}"`)
ok('git-sha', 'git commit SHA (40 hex) in prose', `Fixed in ${r('hex', 40)}.`)
ok('git-sha-url', 'GitHub commit URL', `https://github.com/example-org/example/commit/${r('hex', 40)}`)
ok('short-sha', 'short SHAs (7 and 12 hex)', `Reverts ${r('hex', 7)} and ${r('hex', 12)}`)
ok('sha256', 'sha256 checksum line', `${r('hex', 64)}  app-1.4.2.tar.gz`)
ok('docker-digest', 'container image digest (sha256:)', `image: ghcr.io/example-org/app@sha256:${r('hex', 64)}`)
ok('data-uri', 'base64 PNG data URI (~3 KB)', `background: url(data:image/png;base64,${b64(Buffer.concat([PNG_SIG, bytes(2300)]))});`)
ok('npm-integrity', 'package-lock.json integrity (sha512-)', `      "integrity": "sha512-${b64(bytes(64))}",`)
ok('pnpm-integrity', 'pnpm-lock.yaml integrity', `    resolution: {integrity: sha512-${b64(bytes(64))}}`)
ok('sri', 'Subresource Integrity attribute (sha384-)', `<script src="https://cdn.example.com/lib.js" integrity="sha384-${b64(bytes(48))}" crossorigin="anonymous"></script>`)
ok('go-sum', 'go.sum line (h1:)', `golang.org/x/net v0.30.0 h1:${b64(bytes(32))}`)
ok('asset-hash', 'hashed asset file name', `<script type="module" src="/assets/index-${r('alnum', 8)}.js"></script>`)
ok('ph-sk-short', 'placeholder sk-xxxx', 'OPENAI_API_KEY=sk-xxxx')
ok('ph-sk-proj-x', 'placeholder sk-proj- + 40 x', `OPENAI_API_KEY=${j('sk-', 'proj-')}${'x'.repeat(40)}`)
ok('ph-sk-ant-dots', 'placeholder sk-ant-...', `ANTHROPIC_API_KEY=${j('sk-', 'ant-')}...`)
ok('ph-ghp-x', 'placeholder ghp_ + 36 x', `GITHUB_TOKEN=${j('gh', 'p_')}${'x'.repeat(36)}`)
ok('ph-akia-x', 'placeholder AKIA + 16 X', `AWS_ACCESS_KEY_ID=${j('AK', 'IA')}${'X'.repeat(16)}`)
ok('ph-hf-x', 'placeholder hf_ + 34 x', `HF_TOKEN=${j('hf', '_')}${'x'.repeat(34)}`)
ok('ph-gocspx-x', 'placeholder GOCSPX- + 28 x', `GOOGLE_CLIENT_SECRET=${j('GOC', 'SPX-')}${'x'.repeat(28)}`)
ok('ph-tskey-x', 'placeholder tskey-auth- + 24 x', `TS_AUTHKEY=${j('tskey', '-auth-')}${'x'.repeat(24)}`)
ok('ph-your-key', 'YOUR_API_KEY in code', "const client = createClient({ apiKey: 'YOUR_API_KEY' })")
ok('ph-angle', '<token> in a curl example', 'curl -H "Authorization: Bearer <token>" https://api.example.com/v1/me')
ok('ph-gha-secret', 'GitHub Actions secret reference', '          token: ${{ secrets.NPM_TOKEN }}')
ok('ph-db-url', 'placeholder DB URL (user:password@localhost)', 'DATABASE_URL=postgres://user:password@localhost:5432/app')
ok('ph-pem', 'placeholder key block with "..." body', [pemHead(''), '...', pemHead('', true)].join('\n'), 'by design?')
ok('aws-doc-id', 'AWS docs example key ID (AKIA..EXAMPLE)', `aws_access_key_id = ${j('AK', 'IA', 'IOSFODNN7', 'EXAMPLE')}`)
ok('aws-doc-secret', 'AWS docs example secret key (..EXAMPLEKEY)', `aws_secret_access_key = ${j('wJalrXUtnFEMI/K7MDENG/', 'bPxRfiCY', 'EXAMPLEKEY')}`)
ok('jwtio-example', 'jwt.io default example token', `Authorization: Bearer ${jwt({ sub: '1234567890', name: 'John Doe', iat: 1516239022 }, 'your-256-bit-secret')}`)
ok('stripe-pk', 'Stripe publishable key (pk_live_, public by design)', `const stripe = Stripe('${j('pk', '_live_', r('alnum', 99))}')`)
ok('supabase-anon', 'Supabase anon key (JWT, public by design)', `SUPABASE_ANON_KEY=${jwt({ iss: 'supabase', ref: r('lower', 20), role: 'anon', iat: 1765000000, exp: 2080000000 }, r('alnum', 40))}`, 'debatable')
ok('sentry-dsn', 'Sentry DSN (public client key)', `Sentry.init({ dsn: 'https://${r('hex', 32)}@o${num(6)}.ingest.sentry.io/${num(7)}' })`, 'debatable')
ok('public-key', 'PEM public key', ['-----BEGIN PUBLIC KEY-----', wrap(b64(bytes(294))), '-----END PUBLIC KEY-----'].join('\n'))
ok('certificate', 'PEM certificate', ['-----BEGIN CERTIFICATE-----', wrap(b64(bytes(900))), '-----END CERTIFICATE-----'].join('\n'))
ok('ssh-pubkey', 'OpenSSH public key line', `ssh-ed25519 ${b64(Buffer.concat([hex('0000000b'), Buffer.from('ssh-ed25519'), hex('00000020'), bytes(32)]))} deploy@build-box`)
ok('version-xml', 'four-part version (AssemblyVersion)', `<AssemblyVersion>${j('1.0', '.0.0')}</AssemblyVersion>`)
ok('version-json', 'four-part version in JSON', `"version": "${j('2.0', '.1.3')}"`)
// IPv6 documentation, ULA and link-local addresses as the Taskdesk repo itself writes them.
ok('ipv6-doc', 'IPv6 doc address 2001:db8::1', 'server listens on [2001:db8::1]:443')
ok('ipv6-cf-dns', 'IPv6 public DNS 2606:4700:4700::1111', 'dns 2606:4700:4700::1111')
ok('ipv6-loopback', 'IPv6 loopback in a URL', 'http://[::1]:5270/')
ok('ipv6-ula', 'ULA and link-local ranges', 'fd00::1 and fc00::/7, link-local fe80::/10')
ok('ipv6-ss-line', 'ss output with fe80::1%eth0', 'udp   UNCONN 0      0     [fe80::1%eth0]:546          [::]:*')
ok('ipv6-ts-prefix', 'Tailscale ULA prefix address fd7a:115c:a1e0::1', "for (const addr of ['100.64.0.5', '192.168.1.10', 'fd7a:115c:a1e0::1'])")
ok('ipv6-ts-64', 'Tailscale /64 from the repo (fd7a:115c:a1e0:7a5d::/64)', '  v6: fd7a:115c:a1e0:7a5d::/64')
ok('ipv6-mapped', 'IPv4-mapped IPv6', '::ffff:127.0.0.1 and ::ffff:7f00:1')
ok('ipv6-url', 'ULA addresses in URLs', "'https://[fd12:3456::1]', 'https://[fc00::5]', 'https://[fe80::1]'")

// ---- run -------------------------------------------------------------------------------------------
const git = (args, cwd) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()
const noDeny = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'pscan-bench-')), 'no-denylist.txt') // never created
const targets = []
for (const t of TARGETS) {
  const file = path.join(t.root, 'kit', 'lib', 'privatescan.mjs')
  if (!fs.existsSync(file)) {
    console.error(`${t.label}: no kit/lib/privatescan.mjs under ${t.root}`)
    process.exit(2)
  }
  const mod = await import(pathToFileURL(file).href)
  const config = mod.loadConfig(t.root)
  let head = '?'
  try { head = git(['rev-parse', '--short', 'HEAD'], t.root) } catch {}
  targets.push({
    ...t, file, head,
    scan: text => mod.scanText(text, { config, deny: null }),
    cli: text => spawnSync(process.execPath, [file, 'text', 'bench', '--mask'], { cwd: t.root, input: text, encoding: 'utf8', env: { ...process.env, TASKDESK_PRIVATE_DENYLIST: noDeny } }).status,
  })
}

const cases = [] // { kind: 'secret'|'harmless', id, ctx, text }
const rows = F.map(f => {
  const v = f.make()
  const ctx = {}
  for (const c of Object.keys(CTX)) {
    if (f.kind === 'ctx' && c === 'P') continue
    ctx[c] = (f.ctx?.[c] ?? RENDER[c])(f, v)
    cases.push({ kind: 'secret', id: f.id, ctx: c, text: ctx[c] })
  }
  return { f, ctx }
})
for (const b of B) cases.push({ kind: 'harmless', id: b.id, ctx: '-', text: b.text })

const result = new Map() // `${label}|${id}|${ctx}` -> rule ids
for (const t of targets) for (const k of cases) result.set(`${t.label}|${k.id}|${k.ctx}`, [...new Set(t.scan(k.text).map(x => x.rule))])
const got = (t, id, c) => result.get(`${t.label}|${id}|${c}`)

const out = []
const p = s => out.push(s)
p(`# private-scan benchmark`)
p('')
p(`seed ${SEED}, node ${process.version}, ${F.length} secret formats (${cases.filter(k => k.kind === 'secret').length} cases), ${B.length} harmless strings`)
for (const t of targets) p(`- ${t.label}: ${t.root} @ ${t.head}`)
p('')
p('Contexts: P plain line, E .env line, J JSON value, Y YAML, C code string, M markdown code block.')
p('`+` caught (any finding), `-` missed, `_` not applicable (no prefix: only meaningful next to a key name).')
p('')
p('## Secrets')
p('')
p(`| # | format | group | shape | ${targets.map(t => `${t.label} PEJYCM`).join(' | ')} | rules that fired |`)
p(`|---|---|---|---|${targets.map(() => '---').join('|')}|---|`)
rows.forEach(({ f }, i) => {
  const cells = targets.map(t => Object.keys(CTX).map(c => (f.kind === 'ctx' && c === 'P' ? '_' : got(t, f.id, c).length ? '+' : '-')).join(''))
  const rules = targets.map(t => `${t.label}: ${[...new Set(Object.keys(CTX).flatMap(c => got(t, f.id, c) ?? []))].join(',') || '-'}`).join('; ')
  p(`| ${i + 1} | ${f.name} | ${f.group} | ${f.src} | ${cells.map(c => `\`${c}\``).join(' | ')} | ${rules} |`)
})
p('')
p('### Totals')
p('')
p('| target | cases caught | formats caught in every context | in some | in none |')
p('|---|---|---|---|---|')
for (const t of targets) {
  let caught = 0, total = 0, all = 0, some = 0, none = 0
  for (const { f, ctx } of rows) {
    const hits = Object.keys(ctx).filter(c => got(t, f.id, c).length).length
    caught += hits; total += Object.keys(ctx).length
    if (hits === Object.keys(ctx).length) all++; else if (hits) some++; else none++
  }
  p(`| ${t.label} | ${caught} / ${total} | ${all} | ${some} | ${none} |`)
}
p('')
p(`| context | ${targets.map(t => t.label).join(' | ')} |`)
p(`|---|${targets.map(() => '---').join('|')}|`)
for (const [c, name] of Object.entries(CTX)) {
  p(`| ${c} ${name} | ${targets.map(t => { const ks = rows.filter(r => c in r.ctx); return `${ks.filter(r => got(t, r.f.id, c).length).length} / ${ks.length}` }).join(' | ')} |`)
}
if (targets.length > 1) {
  p('')
  p(`### Changed from ${targets[0].label}`)
  p('')
  for (const t of targets.slice(1)) {
    const diff = rows.filter(({ f, ctx }) => Object.keys(ctx).some(c => !!got(t, f.id, c).length !== !!got(targets[0], f.id, c).length))
    p(`- ${t.label}: ${diff.length ? diff.map(({ f }) => f.name).join('; ') : 'no change'}`)
  }
}
p('')
p('## Harmless strings (false alarms)')
p('')
p(`| # | harmless string | ${targets.map(t => t.label).join(' | ')} | rules that fired | note |`)
p(`|---|---|${targets.map(() => '---').join('|')}|---|---|`)
B.forEach((b, i) => {
  const cells = targets.map(t => (got(t, b.id, '-').length ? 'FLAGGED' : 'ok'))
  const rules = [...new Set(targets.flatMap(t => got(t, b.id, '-')))].join(',') || '-'
  p(`| ${i + 1} | ${b.name} | ${cells.join(' | ')} | ${rules} | ${b.note} |`)
})
p('')
p(`| target | harmless strings flagged |`)
p('|---|---|')
for (const t of targets) p(`| ${t.label} | ${B.filter(b => got(t, b.id, '-').length).length} / ${B.length} |`)

p('')
p('## Checks')
p('')
const self = fs.readFileSync(fileURLToPath(import.meta.url), 'utf8')
for (const t of targets) {
  const f = t.scan(self)
  p(`- This harness file scanned by ${t.label}: ${f.length} finding(s)${f.length ? ` (${[...new Set(f.map(x => x.rule))].join(', ')})` : ''}`)
}
if (USE_CLI) {
  for (const t of targets) {
    const bad = []
    for (const k of cases) {
      const status = t.cli(k.text)
      const inproc = got(t, k.id, k.ctx).length > 0
      if (status !== (inproc ? 1 : 0)) bad.push(`${k.id}/${k.ctx} (exit ${status})`)
    }
    p(`- CLI cross-check, ${t.label}: ${cases.length} cases through \`node kit/lib/privatescan.mjs text\`, ${bad.length} disagreement(s)${bad.length ? `: ${bad.join(', ')}` : ''}`)
  }
} else p('- CLI cross-check: not run (add --cli)')
fs.rmSync(path.dirname(noDeny), { recursive: true, force: true })
console.log(out.join('\n'))
