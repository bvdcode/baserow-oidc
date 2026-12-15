export function loginOptions(options, query) {
  return {
    ...options,
    name: options.items[0].name,
    hasLoginButton: !options.use_login_action,
    hasLoginAction: options.use_login_action,
    default_redirect_url: loginUrl(options.default_redirect_url, query),
  }
}

export function loginUrl(
  redirectUrl,
  { workspaceInvitationToken, invitationLinkSlug, oidc_retry: retry }
) {
  const url = new URL(redirectUrl)
  if (typeof retry === 'string' && retry) {
    url.searchParams.set('oidc_retry', retry)
  } else if (
    typeof workspaceInvitationToken === 'string' &&
    workspaceInvitationToken
  ) {
    url.searchParams.set('workspace_invitation_token', workspaceInvitationToken)
  } else if (typeof invitationLinkSlug === 'string' && invitationLinkSlug) {
    url.searchParams.set('workspace_invitation_link_slug', invitationLinkSlug)
  }
  return url.href
}
