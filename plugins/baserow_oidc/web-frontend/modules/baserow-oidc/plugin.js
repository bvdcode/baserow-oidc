import { defineNuxtPlugin } from '#app'
import { useI18n, useRoute } from '#imports'
import { h } from 'vue'
import { AuthProviderType } from '@baserow/modules/core/authProviderTypes'
import Button from '@baserow/modules/core/components/Button.vue'
import { addQueryParamsToRedirectUrl } from '@baserow/modules/core/utils/url'
import { loginOptions, loginUrl } from './loginUrl.js'

const keyIcon = 'iconoir-key'

function renderLoginButton({
  redirectUrl,
  name,
  small,
  icon,
  options,
  original,
}) {
  const { t } = useI18n()
  if (options) {
    name = options.name
    icon = keyIcon
    redirectUrl = addQueryParamsToRedirectUrl(options.items[0].redirect_url, {
      original,
    })
  }
  const label = t('baserowOidc.login', { provider: name })
  const href = loginUrl(redirectUrl, useRoute().query)
  return h(
    Button,
    {
      tag: 'a',
      type: 'secondary',
      fullWidth: true,
      size: 'large',
      overflow: true,
      'aria-label': label,
      title: label,
      href,
      icon,
    },
    small ? {} : { default: () => label }
  )
}
renderLoginButton.props = [
  'redirectUrl',
  'name',
  'small',
  'icon',
  'invitation',
  'options',
  'original',
]

class OidcProvider extends AuthProviderType {
  static getType() {
    return 'baserow_oidc'
  }

  getName() {
    return 'OpenID Connect'
  }

  getIcon() {
    return keyIcon
  }

  getOrder() {
    return 60
  }

  canCreateNew() {
    return false
  }

  populateLoginOptions(option) {
    const { query } = this.app.$router.currentRoute.value
    return loginOptions(super.populateLoginOptions(option), query)
  }

  getLoginButtonComponent() {
    return renderLoginButton
  }

  getLoginActionComponent() {
    return renderLoginButton
  }
}

export default defineNuxtPlugin({
  name: 'baserow-oidc',
  dependsOn: ['core'],
  setup(app) {
    app.$registry.register('authProvider', new OidcProvider({ app }))
    app.hook('app:mounted', () => {
      const { path, query } = app.$router.currentRoute.value
      if (path === '/login' && query.oidc_error === '1') {
        app.$store.dispatch('toast/error', {
          title: app.$i18n.t('baserowOidc.error'),
        })
      }
    })
  },
})
