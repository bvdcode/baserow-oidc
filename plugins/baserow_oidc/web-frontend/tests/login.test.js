import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { loginOptions, loginUrl } from '../modules/baserow-oidc/loginUrl.js'

const start = 'https://example.org/api/oidc/login/?original=%2Fall-workspaces'

test('retries with the opaque handle and ignores conflicting invitations', () => {
  const href = loginUrl(start, {
    oidc_retry: 'retry-handle',
    workspaceInvitationToken: 'unrelated',
    invitationLinkSlug: 'unrelated',
  })
  assert.equal(href, start + '&oidc_retry=retry-handle')
  assert.equal(loginUrl(start, { oidc_retry: ['x', 'y'] }), start)
})

test('retains the return path and URL-encodes invitations', () => {
  const query = new URL(loginUrl(start, { workspaceInvitationToken: 'a+b&c' }))
    .searchParams
  assert.equal(query.get('original'), '/all-workspaces')
  assert.equal(query.get('workspace_invitation_token'), 'a+b&c')
})

test('places the provider exactly once and keeps automatic invitations', () => {
  const url = 'https://example.org/api/oidc/login/'
  const base = {
    items: [{ name: 'Company', redirect_url: url }],
    default_redirect_url: url,
  }
  const query = { workspaceInvitationToken: 'invitation' }
  const action = loginOptions({ ...base, use_login_action: true }, query)
  assert.equal(action.hasLoginButton, false)
  assert.equal(action.hasLoginAction, true)
  assert.equal(action.name, 'Company')
  const button = loginOptions({ ...base, use_login_action: false }, query)
  assert.equal(button.hasLoginButton, true)
  assert.equal(button.hasLoginAction, false)
  assert.equal(action.default_redirect_url, button.default_redirect_url)
  const redirect = new URL(action.default_redirect_url)
  redirect.searchParams.append('original', '/workspace/4')
  assert.deepEqual(redirect.searchParams.getAll('workspace_invitation_token'), [
    'invitation',
  ])
  assert.equal(redirect.searchParams.get('original'), '/workspace/4')
})

test('passes one invitation and ignores unrelated callback parameters', () => {
  const params = {
    invitationLinkSlug: 'team',
    code: 'invalid',
    state: 'invalid',
  }
  assert.equal(
    loginUrl(start, params),
    start + '&workspace_invitation_link_slug=team'
  )
  assert.equal(
    loginUrl(start, { ...params, workspaceInvitationToken: 'invited' }),
    start + '&workspace_invitation_token=invited'
  )
  assert.equal(loginUrl(start, { invitationLinkSlug: ['x', 'y'] }), start)
})

test('provides login and error messages for every Baserow 3.0.1 language', () => {
  for (const code of ['en', 'fr', 'nl', 'de', 'es', 'it', 'pl', 'ko', 'uk']) {
    const file = new URL(
      '../modules/baserow-oidc/locales/' + code + '.json',
      import.meta.url
    )
    const messages = JSON.parse(readFileSync(file, 'utf8')).baserowOidc
    assert.match(messages.login, /\{provider\}/)
    assert.ok(messages.error.trim().length > 0)
  }
})
